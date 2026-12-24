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

use arc_swap::ArcSwap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use std::time::Instant;

use axum::Router;
use axum::extract::{ConnectInfo, Query, Request as HttpRequest, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, ETAG, HOST, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::GeneralPurpose;
use base64::engine::{DecodePaddingMode, GeneralPurposeConfig};
use governor::clock::Clock as _;
use hickory_server::net::xfer::Protocol as HickoryProtocol;
use hickory_server::server::Request;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use serde::Deserialize;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::{ListenerConfig, Protocol};
use crate::listeners::ListenerRuntime;
use crate::net::{HANDSHAKE_TIMEOUT, apply_dscp, normalize_ip};
use crate::query::{AdmissionError, QueryService};
use crate::rate_limit::RateKey;
use crate::tls::TlsState;
use crate::web::{WebSnapshot, content_etag};

const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
const DNS_MEDIA_TYPE: &str = "application/dns-message";
const HTTP_HEADER_OVERHEAD: usize = 8192;
const MIN_HTTP_BUF_SIZE: usize = 8192;
const STATIC_CACHE_CONTROL: &str = "public, max-age=300";

#[derive(Clone)]
pub struct DohRuntimeState {
    pub hostname: String,
    pub port: u16,
    pub max_concurrent_requests: usize,
    pub max_doh_body: usize,
    pub max_doh_uri: usize,
    pub tcp_notsent_lowat: u32,
    pub concurrency: Arc<Semaphore>,
    pub web: Option<Arc<WebSnapshot>>,
    pub content_security_policy: Arc<str>,
}

fn embedded_css() -> &'static (axum::body::Bytes, String) {
    static CSS: std::sync::OnceLock<(axum::body::Bytes, String)> = std::sync::OnceLock::new();
    CSS.get_or_init(|| {
        let bytes =
            axum::body::Bytes::from_static(include_str!("../assets/landing.css").as_bytes());
        let etag = content_etag(&bytes);
        (bytes, etag)
    })
}

#[derive(Clone)]
pub struct DohState {
    pub service: Arc<QueryService>,
    pub runtime: Arc<ArcSwap<DohRuntimeState>>,
    pub ready: Arc<AtomicBool>,
}

#[derive(Clone)]
struct BufferResponseHandler {
    bytes: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

#[derive(Deserialize)]
struct DohQuery {
    #[serde(default)]
    dns: Option<String>,
}

#[async_trait::async_trait]
impl hickory_server::server::ResponseHandler for BufferResponseHandler {
    async fn send_response<'a>(
        &mut self,
        response: hickory_server::zone_handler::MessageResponse<
            '_,
            'a,
            impl Iterator<Item = &'a hickory_server::proto::rr::Record> + Send + 'a,
            impl Iterator<Item = &'a hickory_server::proto::rr::Record> + Send + 'a,
            impl Iterator<Item = &'a hickory_server::proto::rr::Record> + Send + 'a,
            impl Iterator<Item = &'a hickory_server::proto::rr::Record> + Send + 'a,
        >,
    ) -> Result<hickory_server::server::ResponseInfo, hickory_server::net::NetError> {
        let mut bytes = Vec::new();
        let mut encoder = hickory_server::proto::serialize::binary::BinEncoder::new(&mut bytes);
        encoder.set_max_size(u16::MAX);
        let info = response.destructive_emit(&mut encoder)?;
        *self.bytes.lock().expect("response buffer lock poisoned") = Some(bytes);
        Ok(info)
    }
}

const URL_SAFE_OPTIONAL_PAD: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub struct DohListenerParams {
    pub max_concurrent_requests: usize,
    pub max_doh_body: usize,
    pub max_doh_uri: usize,
    pub hostname: String,
    pub web: Option<Arc<WebSnapshot>>,
    pub content_security_policy: Arc<str>,
    pub ready: Arc<AtomicBool>,
}

pub async fn start_doh_listener(
    listener: &ListenerConfig,
    service: QueryService,
    tls_state: Arc<TlsState>,
    params: DohListenerParams,
) -> anyhow::Result<ListenerRuntime> {
    let DohListenerParams {
        max_concurrent_requests,
        max_doh_body,
        max_doh_uri,
        hostname,
        web,
        content_security_policy,
        ready,
    } = params;
    let max_connections = listener
        .limits
        .effective(listener.protocol)
        .max_connections
        .expect("stream connection limit") as usize;

    let query_state = service.state();
    let service = Arc::new(service);
    let doh_runtime = Arc::new(ArcSwap::from_pointee(DohRuntimeState {
        hostname: hostname.clone(),
        port: listener.address.port(),
        max_concurrent_requests,
        max_doh_body,
        max_doh_uri,
        tcp_notsent_lowat: listener.tcp_notsent_lowat(),
        concurrency: Arc::new(Semaphore::new(max_concurrent_requests)),
        web,
        content_security_policy,
    }));

    let socket = tokio::net::TcpListener::bind(listener.address)
        .await
        .map_err(|error| {
            anyhow::anyhow!(
                "listener {:?}: failed to bind TCP socket {}: {}",
                listener.name,
                listener.address,
                error
            )
        })?;
    let bound_address = socket.local_addr().map_err(|error| {
        anyhow::anyhow!(
            "listener {:?}: failed to inspect TCP socket {}: {}",
            listener.name,
            listener.address,
            error
        )
    })?;
    crate::listeners::apply_listener_dscp(listener, &socket, bound_address);

    tracing::info!(
        listener = %listener.name,
        protocol = "doh",
        address = %bound_address,
        "listener started"
    );

    let state = DohState {
        service: service.clone(),
        runtime: doh_runtime.clone(),
        ready: ready.clone(),
    };

    let app = Router::new()
        .route("/dns-query", get(dns_query).post(dns_query))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .fallback(web_fallback)
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            doh_guard,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state,
            security_headers,
        ));

    let token = CancellationToken::new();
    let task_token = token.clone();
    let tls_state_swap = Arc::new(ArcSwap::from_pointee(Some(tls_state.clone())));
    let tls_state_for_task = tls_state_swap.clone();
    let max_connections_state = Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(
        max_connections,
    ))));
    let max_connections_state_for_task = max_connections_state.clone();
    let service_for_task = service.clone();
    let doh_runtime_for_task = doh_runtime.clone();
    let listener_name = listener.name.clone();
    let listener_dscp = listener.dscp;
    let app_for_task = app.clone();

    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        let mut tcp_notsent_lowat_disabled = false;
        let mut connection_dscp_enabled = true;
        loop {
            tokio::select! {
                _ = task_token.cancelled() => break,
                accept = socket.accept() => {
                    let (tcp_stream, src_addr) = match accept {
                        Ok(result) => result,
                        Err(error) => {
                            tracing::debug!(listener = %listener_name, error = %error, "error accepting DoH connection");
                            tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                            continue;
                        }
                    };

                    let semaphore = max_connections_state_for_task.load();
                    let permit = match semaphore.as_ref().clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            tracing::debug!(listener = %listener_name, src = %src_addr, "DoH connection cap reached");
                            drop(tcp_stream);
                            continue;
                        }
                    };

                    if connection_dscp_enabled
                        && let Some(dscp) = listener_dscp
                        && let Err(error) = apply_dscp(&tcp_stream, src_addr, dscp)
                    {
                        connection_dscp_enabled = false;
                        tracing::warn!(
                            listener = %listener_name,
                            src = %src_addr,
                            dscp,
                            error = %error,
                            "failed to set DoH connection DSCP; disabling it for this listener"
                        );
                    }

                    let tls_state = tls_state_for_task.load();
                    let tls_state = match tls_state.as_ref().clone() {
                        Some(tls_state) => tls_state,
                        None => {
                            tracing::debug!(listener = %listener_name, src = %src_addr, "dropping DoH connection without TLS state");
                            drop(tcp_stream);
                            continue;
                        }
                    };
                    let idle_state = service_for_task.state();
                    let token = task_token.clone();
                    let app = app_for_task.clone();
                    let doh_runtime = doh_runtime_for_task.load();
                    let max_streams = doh_runtime.max_concurrent_requests as u32;
                    let max_doh_uri = doh_runtime.max_doh_uri;
                    let tcp_notsent_lowat = doh_runtime.tcp_notsent_lowat;
                    drop(doh_runtime);
                    if tcp_notsent_lowat != 0
                        && !tcp_notsent_lowat_disabled
                        && let Err(error) =
                            apply_tcp_notsent_lowat(&tcp_stream, tcp_notsent_lowat)
                    {
                        tcp_notsent_lowat_disabled = true;
                        tracing::warn!(
                            listener = %listener_name,
                            src = %src_addr,
                            value = tcp_notsent_lowat,
                            error = %error,
                            "failed to set DoH TCP_NOTSENT_LOWAT; disabling it for this listener until restart"
                        );
                    }
                    connections.spawn(async move {
                        let _permit = permit;
                        let handshake = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls_state.acceptor().accept(tcp_stream));
                        let tls_stream = match tokio::select! {
                            _ = token.cancelled() => return,
                            result = handshake => result,
                        } {
                            Ok(Ok(stream)) => stream,
                            Ok(Err(error)) => {
                                tracing::debug!(src = %src_addr, error = %error, "DoH TLS handshake failed");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!(src = %src_addr, "DoH TLS handshake timed out");
                                return;
                            }
                        };

                        let io = hyper_util::rt::TokioIo::new(tls_stream);
                        let peer = src_addr;
                        let base_service = app.clone().into_service::<hyper::body::Incoming>();
                        let activity = Arc::new(tokio::sync::Notify::new());
                        let active = Arc::new(AtomicUsize::new(0));
                        let tower_service = PeerTowerService {
                            inner: base_service,
                            peer,
                            activity: activity.clone(),
                            active: active.clone(),
                        };
                        let service = hyper_util::service::TowerToHyperService::new(tower_service);
                        let mut builder = AutoBuilder::new(TokioExecutor::new());
                        let header_limit =
                            max_doh_uri.saturating_add(HTTP_HEADER_OVERHEAD).max(MIN_HTTP_BUF_SIZE);
                        builder.http1().timer(TokioTimer::new());
                        builder.http1().header_read_timeout(idle_state.load().idle_timeout);
                        builder.http1().max_buf_size(header_limit);
                        builder.http2().timer(TokioTimer::new());
                        builder.http2().max_header_list_size(u32::try_from(header_limit).unwrap_or(u32::MAX));
                        builder.http2().max_concurrent_streams(max_streams);
                        let conn = builder.serve_connection(io, service);
                        tokio::pin!(conn);
                        loop {
                            tokio::select! {
                                result = &mut conn => {
                                    if let Err(error) = result {
                                        tracing::debug!(src = %src_addr, error = %error, "DoH connection error");
                                    }
                                    break;
                                }
                                _ = token.cancelled() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = (&mut conn).await;
                                    break;
                                }
                                _ = activity.notified() => {}
                                _ = tokio::time::sleep(idle_state.load().idle_timeout) => {
                                    if active.load(Ordering::Relaxed) == 0 {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
                result = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = result {
                        tracing::debug!(error = %error, "DoH connection task failed");
                    }
                }
            }
        }

        while connections.join_next().await.is_some() {}

        Ok(())
    });

    Ok(ListenerRuntime {
        name: listener.name.clone(),
        protocol: Protocol::Doh,
        address: listener.address,
        bound_address,
        token,
        query_state,
        tls_state: tls_state_swap,
        startup_dscp: listener.dscp,
        configured_dscp: listener.dscp,
        doh_runtime: Some(doh_runtime),
        max_connections: Some(max_connections_state),
        task,
    })
}

async fn doh_guard(
    State(state): State<DohState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: HttpRequest,
    next: Next,
) -> Response {
    let runtime = state.runtime.load_full();
    if request
        .uri()
        .path_and_query()
        .is_some_and(|uri| uri.as_str().len() > runtime.max_doh_uri)
    {
        return StatusCode::URI_TOO_LONG.into_response();
    }
    if let Err(status) = validate_host(
        request.headers(),
        request.uri(),
        &runtime.hostname,
        runtime.port,
    ) {
        return status.into_response();
    }
    let source = normalize_ip(peer.ip());
    let query_state = state.service.snapshot();
    if !query_state.acl.is_allowed(source, Protocol::Doh) {
        state.service.stats().record_acl_denied();
        return StatusCode::FORBIDDEN.into_response();
    }
    let _static_permit = if !matches!(request.uri().path(), "/dns-query" | "/healthz" | "/readyz") {
        if let Err(until) = query_state.rate_limiter.check_key(&RateKey::from(source)) {
            state.service.stats().record_rate_limited();
            return rate_limited_response(
                until.wait_time_from(query_state.rate_limiter.clock().now()),
            );
        }
        match runtime.concurrency.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                state.service.stats().record_overloaded();
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
    } else {
        None
    };
    next.run(request).await
}

fn rate_limited_response(retry_after: Duration) -> Response {
    let seconds = retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() != 0))
        .max(1);
    let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        HeaderValue::from_str(&seconds.to_string()).expect("retry seconds"),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn dns_query(
    State(state): State<DohState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(params): Query<DohQuery>,
    method: Method,
    request: HttpRequest,
) -> Response {
    let started = Instant::now();
    if method != Method::GET && method != Method::POST {
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response.headers_mut().insert(
            axum::http::header::ALLOW,
            HeaderValue::from_static("GET, POST"),
        );
        return response;
    }
    let runtime = state.runtime.load_full();
    let max_doh_body = runtime.max_doh_body;
    let concurrency = runtime.concurrency.clone();
    let query_state = state.service.snapshot();
    let inflight = state.service.inflight();

    let inflight_permit = match state
        .service
        .admit_with_retry(peer.ip(), &query_state, inflight)
    {
        Ok(permit) => permit,
        Err(rejection) => match rejection.reason {
            AdmissionError::AclDenied => return StatusCode::FORBIDDEN.into_response(),
            AdmissionError::RateLimited => {
                return rate_limited_response(
                    rejection.retry_after.expect("rate limit retry time"),
                );
            }
            AdmissionError::Overloaded => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        },
    };
    let doh_permit = match concurrency.try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            state.service.stats().record_overloaded();
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };

    let dns_bytes = match method {
        Method::GET => {
            let Some(value) = params.dns else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            match decode_dns(&value, max_doh_body) {
                Ok(bytes) => bytes,
                Err(status) => return status.into_response(),
            }
        }
        Method::POST => {
            if !valid_content_type(request.headers()) {
                return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
            }
            if request
                .headers()
                .get(axum::http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<usize>().ok())
                .is_some_and(|length| length > max_doh_body)
            {
                return StatusCode::PAYLOAD_TOO_LARGE.into_response();
            }
            let bytes = match tokio::time::timeout(
                crate::query::remaining_timeout(started, query_state.query_timeout),
                axum::body::to_bytes(request.into_body(), max_doh_body),
            )
            .await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
                Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
            };
            if bytes.is_empty() {
                return StatusCode::BAD_REQUEST.into_response();
            }
            bytes.to_vec()
        }
        _ => {
            let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
            response.headers_mut().insert(
                axum::http::header::ALLOW,
                HeaderValue::from_static("GET, POST"),
            );
            return response;
        }
    };

    let request = match Request::from_bytes(dns_bytes, peer, HickoryProtocol::Tcp) {
        Ok(request) => request,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };

    let buffer = Arc::new(std::sync::Mutex::new(None));
    let response_handle = BufferResponseHandler {
        bytes: buffer.clone(),
    };

    state
        .service
        .handle_admitted_request(
            response_handle,
            &crate::query::ResponseContext::new(&request, &query_state, started, true),
        )
        .await;

    let bytes = buffer
        .lock()
        .expect("response buffer lock poisoned")
        .take()
        .unwrap_or_default();
    if bytes.is_empty() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(CACHE_CONTROL, "no-store")
        .header(CONTENT_TYPE, DNS_MEDIA_TYPE)
        .header("x-content-type-options", "nosniff")
        .body(axum::body::Body::from(bytes))
        .unwrap();

    let _ = (inflight_permit, doh_permit);
    response
}

fn embedded_landing_page(hostname: &str, snapshot: &crate::stats::StatsSnapshot) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Echoic</title>
  <link rel="stylesheet" href="/assets/landing.css">
</head>
<body>
  <h1>Echoic</h1>
  <p>Recursive DNS resolver with DNSSEC.</p>
  <h2>DoH</h2>
  <p>Endpoint: <code>https://{hostname}/dns-query</code></p>
  <h2>DoT</h2>
  <p>Use TLS on port 853 with ALPN <code>dot</code>.</p>
  <h2>Statistics</h2>
  <h3>Requests by protocol</h3>
  <table>
    <tr><th>Protocol</th><th>Requests</th></tr>
    <tr><td>UDP</td><td>{udp}</td></tr>
    <tr><td>TCP</td><td>{tcp}</td></tr>
    <tr><td>DoT</td><td>{dot}</td></tr>
    <tr><td>DoH</td><td>{doh}</td></tr>
    <tr><td>Total</td><td>{total}</td></tr>
  </table>
  <h3>Miscellaneous</h3>
  <table>
    <tr><th>Metric</th><th>Value</th></tr>
    <tr><td>Blocked requests</td><td>{blocked}</td></tr>
    <tr><td>Cache hit rate</td><td>{cache_hit_rate}</td></tr>
  </table>
</body>
</html>"#,
        hostname = hostname,
        udp = snapshot.udp,
        tcp = snapshot.tcp,
        dot = snapshot.dot,
        doh = snapshot.doh,
        total = snapshot.total,
        blocked = snapshot.blocked,
        cache_hit_rate = cache_hit_rate(snapshot),
    )
}

async fn web_fallback(
    State(state): State<DohState>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Response {
    if method != Method::GET && method != Method::HEAD {
        let mut response = StatusCode::METHOD_NOT_ALLOWED.into_response();
        response.headers_mut().insert(
            axum::http::header::ALLOW,
            HeaderValue::from_static("GET, HEAD"),
        );
        return response;
    }
    let Some(segments) = normalize_segments(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let runtime = state.runtime.load();
    let head = method == Method::HEAD;
    match &runtime.web {
        None => {
            if segments.is_empty() {
                let snapshot = state.service.stats().snapshot();
                file_response(
                    &axum::body::Bytes::from(embedded_landing_page(&runtime.hostname, &snapshot)),
                    "text/html; charset=utf-8",
                    "no-store",
                    None,
                    &headers,
                    head,
                )
            } else if segments == ["assets", "landing.css"] {
                let (bytes, etag) = embedded_css();
                file_response(
                    bytes,
                    "text/css; charset=utf-8",
                    STATIC_CACHE_CONTROL,
                    Some(etag),
                    &headers,
                    head,
                )
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }
        Some(web) => {
            if segments.is_empty() || segments == ["index.html"] {
                match web.index_html() {
                    Some(template) => {
                        let snapshot = state.service.stats().snapshot();
                        let html = render_index_template(template, &runtime.hostname, &snapshot);
                        file_response(
                            &axum::body::Bytes::from(html),
                            "text/html; charset=utf-8",
                            "no-store",
                            None,
                            &headers,
                            head,
                        )
                    }
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            } else {
                let joined = segments.join("/");
                if let Some(file) = web.get(&joined) {
                    file_response(
                        &file.bytes,
                        file.content_type,
                        STATIC_CACHE_CONTROL,
                        Some(&file.etag),
                        &headers,
                        head,
                    )
                } else {
                    let mut index_path = joined;
                    index_path.push_str("/index.html");
                    match web.get(&index_path) {
                        Some(file) => file_response(
                            &file.bytes,
                            file.content_type,
                            STATIC_CACHE_CONTROL,
                            Some(&file.etag),
                            &headers,
                            head,
                        ),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }
        }
    }
}

fn file_response(
    bytes: &axum::body::Bytes,
    content_type: &str,
    cache_control: &str,
    etag: Option<&str>,
    headers: &HeaderMap,
    head: bool,
) -> Response {
    let etag_value = etag.map(|etag| HeaderValue::from_str(etag).expect("static etag value"));
    if let (Some(etag), Some(etag_value)) = (etag, &etag_value)
        && headers
            .get(IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| etag_matches(value, etag))
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(ETAG, etag_value)
            .header(CACHE_CONTROL, cache_control)
            .body(axum::body::Body::empty())
            .unwrap();
    }
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, cache_control)
        .header(axum::http::header::CONTENT_LENGTH, bytes.len().to_string());
    if let Some(etag_value) = etag_value {
        builder = builder.header(ETAG, etag_value);
    }
    builder
        .body(axum::body::Body::from(if head {
            axum::body::Bytes::new()
        } else {
            bytes.clone()
        }))
        .unwrap()
}

fn etag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|candidate| {
        let candidate = candidate.trim();
        candidate == "*"
            || candidate
                .strip_prefix("W/")
                .unwrap_or(candidate)
                .eq_ignore_ascii_case(etag)
    })
}

fn normalize_segments(path: &str) -> Option<Vec<String>> {
    let decoded = percent_decode(path)?;
    if decoded.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return None;
    }
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." || segment.contains('\\') {
            return None;
        }
        segments.push(segment.to_owned());
    }
    Some(segments)
}

fn percent_decode(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_value(*bytes.get(index + 1)?)?;
            let low = hex_value(*bytes.get(index + 2)?)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn cache_hit_rate(snapshot: &crate::stats::StatsSnapshot) -> String {
    let cache_total = snapshot.cache_hits + snapshot.cache_misses;
    if cache_total == 0 {
        "0.0%".to_owned()
    } else {
        format!(
            "{:.1}%",
            snapshot.cache_hits as f64 / cache_total as f64 * 100.0
        )
    }
}

fn render_index_template(
    template: &str,
    hostname: &str,
    snapshot: &crate::stats::StatsSnapshot,
) -> String {
    let cache_hit_rate = cache_hit_rate(snapshot);
    let values = [
        ("hostname", hostname.to_owned()),
        ("udp", snapshot.udp.to_string()),
        ("tcp", snapshot.tcp.to_string()),
        ("dot", snapshot.dot.to_string()),
        ("doh", snapshot.doh.to_string()),
        ("total", snapshot.total.to_string()),
        ("acl_denied", snapshot.acl_denied.to_string()),
        ("rate_limited", snapshot.rate_limited.to_string()),
        ("overloaded", snapshot.overloaded.to_string()),
        ("servfail", snapshot.servfail.to_string()),
        ("blocked", snapshot.blocked.to_string()),
        ("cache_hits", snapshot.cache_hits.to_string()),
        ("cache_misses", snapshot.cache_misses.to_string()),
        ("cache_hit_rate", cache_hit_rate),
    ];

    let mut rendered = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        rendered.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("}}") {
            let raw = &after[..end];
            let key = raw.trim();
            if let Some((_, value)) = values.iter().find(|(name, _)| *name == key) {
                rendered.push_str(value);
            } else {
                rendered.push_str("{{");
                rendered.push_str(raw);
                rendered.push_str("}}");
            }
            rest = &after[end + 2..];
        } else {
            rendered.push_str(&rest[start..]);
            rest = "";
        }
    }
    rendered.push_str(rest);
    rendered
}

async fn metrics(State(state): State<DohState>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(
            state
                .service
                .stats()
                .prometheus(state.service.inflight().available_permits()),
        ))
        .unwrap()
}

async fn healthz() -> Response {
    let mut response = (StatusCode::OK, "ok\n").into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

async fn readyz(State(state): State<DohState>) -> Response {
    let ready = state.ready.load(Ordering::Relaxed);
    let (status, body) = if ready {
        (StatusCode::OK, "ok\n")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n")
    };
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

async fn security_headers(
    State(state): State<DohState>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Response {
    let csp = state.runtime.load().content_security_policy.clone();
    let mut response = next.run(request).await;
    add_security_headers(&mut response, &csp);
    response
}

fn add_security_headers(response: &mut Response, content_security_policy: &str) {
    let headers = response.headers_mut();
    headers
        .entry("strict-transport-security")
        .or_insert(HeaderValue::from_static("max-age=31536000"));
    headers.entry("content-security-policy").or_insert_with(|| {
        HeaderValue::from_str(content_security_policy).unwrap_or_else(|_| {
            HeaderValue::from_static(crate::config::DEFAULT_CONTENT_SECURITY_POLICY)
        })
    });
    headers
        .entry("referrer-policy")
        .or_insert(HeaderValue::from_static("no-referrer"));
    headers
        .entry("x-frame-options")
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry("x-content-type-options")
        .or_insert(HeaderValue::from_static("nosniff"));
}

fn validate_host(
    headers: &HeaderMap,
    uri: &Uri,
    expected: &str,
    expected_port: u16,
) -> Result<(), StatusCode> {
    let authority = uri.authority().map(|value| value.as_str());
    let host_header = headers.get(HOST).and_then(|value| value.to_str().ok());

    let authority = authority
        .map(|value| normalize_authority(value, expected_port))
        .transpose()?;
    let host_header = host_header
        .map(|value| normalize_authority(value, expected_port))
        .transpose()?;

    if let (Some(authority), Some(host_header)) = (&authority, &host_header)
        && authority != host_header
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let (name, _) = authority.or(host_header).ok_or(StatusCode::BAD_REQUEST)?;
    if !name.eq_ignore_ascii_case(expected) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

fn normalize_authority(
    value: &str,
    default_port: u16,
) -> Result<(String, Option<u16>), StatusCode> {
    let (name, port) = split_host_port(value);
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let port = match port {
        Some(port) => Some(port.parse::<u16>().map_err(|_| StatusCode::BAD_REQUEST)?),
        None => None,
    };
    let normalized_port = Some(port.unwrap_or(default_port)).filter(|port| *port != default_port);
    Ok((name, normalized_port))
}

fn split_host_port(value: &str) -> (&str, Option<&str>) {
    if let Some(rest) = value.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &value[..=end + 1];
        let remainder = &value[end + 2..];
        if let Some(port) = remainder.strip_prefix(':')
            && !port.is_empty()
            && port.chars().all(|ch| ch.is_ascii_digit())
        {
            return (host, Some(port));
        }
        return (host, None);
    }

    if let Some((host, port)) = value.rsplit_once(':')
        && !host.is_empty()
        && !port.is_empty()
        && port.chars().all(|ch| ch.is_ascii_digit())
    {
        return (host, Some(port));
    }
    (value, None)
}

fn decode_dns(value: &str, max: usize) -> Result<Vec<u8>, StatusCode> {
    if value.chars().any(char::is_whitespace) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let bytes = URL_SAFE_OPTIONAL_PAD
        .decode(value)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if bytes.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if bytes.len() > max {
        return Err(StatusCode::URI_TOO_LONG);
    }
    Ok(bytes)
}

fn valid_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().eq_ignore_ascii_case(DNS_MEDIA_TYPE))
        .unwrap_or(false)
}

#[derive(Clone)]
struct PeerTowerService<S> {
    inner: S,
    peer: SocketAddr,
    activity: Arc<tokio::sync::Notify>,
    active: Arc<AtomicUsize>,
}

impl<S> tower::Service<hyper::Request<hyper::body::Incoming>> for PeerTowerService<S>
where
    S: tower::Service<hyper::Request<hyper::body::Incoming>> + Clone,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: hyper::Request<hyper::body::Incoming>) -> Self::Future {
        request
            .extensions_mut()
            .insert(axum::extract::ConnectInfo(self.peer));
        let guard = HttpActivity {
            active: self.active.clone(),
            activity: self.activity.clone(),
        };
        guard.active.fetch_add(1, Ordering::Relaxed);
        guard.activity.notify_one();
        let future = self.inner.call(request);
        Box::pin(async move {
            let _guard = guard;
            future.await
        })
    }
}

struct HttpActivity {
    active: Arc<AtomicUsize>,
    activity: Arc<tokio::sync::Notify>,
}

impl Drop for HttpActivity {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
        self.activity.notify_one();
    }
}

fn apply_tcp_notsent_lowat(stream: &tokio::net::TcpStream, value: u32) -> std::io::Result<()> {
    socket2::SockRef::from(stream).set_tcp_notsent_lowat(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Protocol;
    use crate::stats::Stats;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn applies_tcp_notsent_lowat_to_stream() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let address = listener.local_addr().expect("listener address");
        let client = tokio::spawn(async move {
            tokio::net::TcpStream::connect(address)
                .await
                .expect("connect")
        });
        let (stream, _) = listener.accept().await.expect("accept");
        let _client = client.await.expect("client task");

        match apply_tcp_notsent_lowat(&stream, 32_768) {
            Ok(()) => {
                let socket = socket2::SockRef::from(&stream);
                assert_eq!(socket.tcp_notsent_lowat().expect("read option"), 32_768);
            }
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {}
            Err(error) => panic!("set option: {error}"),
        }
    }

    #[test]
    fn rate_limit_response_rounds_retry_time_up_and_disables_caching() {
        for (wait, seconds) in [
            (Duration::ZERO, "1"),
            (Duration::from_nanos(1), "1"),
            (Duration::from_secs(1), "1"),
            (Duration::from_secs(1) + Duration::from_nanos(1), "2"),
            (Duration::from_secs(65), "65"),
        ] {
            let response = rate_limited_response(wait);
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(response.headers()[axum::http::header::RETRY_AFTER], seconds);
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        }
    }

    #[test]
    fn decode_dns_accepts_padded_and_unpadded_urlsafe_input() {
        let expected = vec![1, 2, 3, 4];
        assert_eq!(decode_dns("AQIDBA==", 16).expect("padded"), expected);
        assert_eq!(decode_dns("AQIDBA", 16).expect("unpadded"), expected);
    }

    #[test]
    fn decode_dns_rejects_standard_alphabet_whitespace_and_empty_input() {
        for value in ["+/8=", "AQID BA", "", "!!!"] {
            assert_eq!(
                decode_dns(value, 16),
                Err(StatusCode::BAD_REQUEST),
                "value {value:?}"
            );
        }
    }

    #[test]
    fn decode_dns_rejects_decoded_input_over_the_limit() {
        assert_eq!(decode_dns("AQIDBA", 3), Err(StatusCode::URI_TOO_LONG));
    }

    #[test]
    fn authority_normalization_uses_the_listener_port_as_default() {
        assert_eq!(
            normalize_authority("[::1]:8443", 8443).expect("bracketed authority"),
            ("[::1]".to_owned(), None)
        );
        assert_eq!(
            normalize_authority("Example.COM.:443", 8443).expect("explicit port"),
            ("example.com".to_owned(), Some(443))
        );
        assert_eq!(
            normalize_authority("example.com", 8443).expect("implicit port"),
            ("example.com".to_owned(), None)
        );
        assert!(normalize_authority("example.com:99999", 8443).is_err());
    }

    #[test]
    fn host_validation_compares_authority_and_host_ports() {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("example.com:8443"));
        let uri = "https://example.com/dns-query".parse::<Uri>().expect("uri");
        assert!(validate_host(&headers, &uri, "example.com", 8443).is_ok());

        let mut mismatched = HeaderMap::new();
        mismatched.insert(HOST, HeaderValue::from_static("example.com:443"));
        assert_eq!(
            validate_host(&mismatched, &uri, "example.com", 8443),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn landing_template_replaces_placeholders() {
        let stats = Stats::default();
        stats.record(Protocol::Udp);
        let snapshot = stats.snapshot();
        let rendered = render_index_template(
            "{{hostname}} {{  udp  }} {{cache_hit_rate}} {{blocked}} {{unknown}}",
            "example.com",
            &snapshot,
        );
        assert_eq!(rendered, "example.com 1 0.0% 0 {{unknown}}");
    }

    #[test]
    fn normalize_segments_decodes_and_rejects_traversal() {
        let segments = |parts: &[&str]| Some(parts.iter().map(|part| part.to_string()).collect());
        assert_eq!(normalize_segments("/"), segments(&[]));
        assert_eq!(normalize_segments("/a/b.txt"), segments(&["a", "b.txt"]));
        assert_eq!(normalize_segments("//a/./b/"), segments(&["a", "b"]));
        assert_eq!(normalize_segments("/a%2fb"), segments(&["a", "b"]));
        assert_eq!(normalize_segments("/a+b"), segments(&["a+b"]));
        assert_eq!(normalize_segments("/%2e%2e/etc"), None);
        assert_eq!(normalize_segments("/a/../b"), None);
        assert_eq!(normalize_segments("/a%5cb"), None);
        assert_eq!(normalize_segments("/%zz"), None);
        assert_eq!(normalize_segments("/%ff"), None);
        assert_eq!(percent_decode("/a+b"), Some("/a+b".to_owned()));
    }

    #[test]
    fn etag_matches_strong_weak_list_and_star_forms() {
        assert!(etag_matches("\"a\"", "\"a\""));
        assert!(etag_matches("W/\"a\"", "\"a\""));
        assert!(etag_matches("\"x\", \"a\"", "\"a\""));
        assert!(etag_matches(" \"x\" , W/\"a\" ", "\"a\""));
        assert!(etag_matches("*", "\"a\""));
        assert!(!etag_matches("\"x\"", "\"a\""));
        assert!(!etag_matches("", "\"a\""));
    }
}
