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
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use arc_swap::ArcSwap;
use notify::{Config as NotifyConfig, Event, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use crate::config::{Config, EffectiveListenerLimits, Protocol};
use crate::doh::{DohListenerParams, DohRuntimeState, start_doh_listener};
use crate::dot::start_dot_listener;
use crate::listeners::{ListenerRuntime, start_listener};
use crate::persistent_cache::PersistentDnsCache;
use crate::query::{ListenerQueryState, QueryService};
use crate::rate_limit::{KeyedRateLimiter, keyed_limiter};
use crate::recursor::{CachedRecursiveResolver, RecursorHandle, build_recursor_with_pacer};
use crate::rpz::RpzPolicy;
use crate::stats::Stats;
use crate::tls::{TlsState, install_crypto_provider};
use crate::upstream::UpstreamPacer;
use crate::web::WebSnapshot;

pub type ReloadHandle = tracing_subscriber::reload::Handle<EnvFilter, tracing_subscriber::Registry>;

const LISTENER_HEALTH_INTERVAL: Duration = Duration::from_secs(1);
const RELOAD_DEBOUNCE: Duration = Duration::from_millis(250);
const RATE_LIMITER_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);
const FINGERPRINT_BUFFER_CAPACITY: usize = 8192;

#[derive(Debug)]
enum ReloadTrigger {
    File(Event),
    Signal,
}

#[derive(Clone)]
struct ReloadFileCache {
    blocklist: Arc<RpzPolicy>,
    fingerprints: HashMap<PathBuf, Option<u64>>,
    web: Option<WebCacheEntry>,
}

#[derive(Clone)]
struct WebCacheEntry {
    root: PathBuf,
    fingerprint: crate::web::WebFingerprint,
    snapshot: Arc<WebSnapshot>,
}

struct ReloadContext {
    config: Arc<ArcSwap<Config>>,
    config_path: Option<PathBuf>,
    recursor_signature: Mutex<String>,
    upstream: Arc<UpstreamPacer>,
    resolver: RecursorHandle,
    cache_handle: Arc<ArcSwap<Option<Arc<PersistentDnsCache>>>>,
    inflight: Arc<ArcSwap<Arc<Semaphore>>>,
    runtimes: Arc<Mutex<Vec<ListenerRuntime>>>,
    logging_reload: Option<ReloadHandle>,
    limiters: Arc<ArcSwap<Vec<Arc<KeyedRateLimiter>>>>,
    file_cache: Arc<Mutex<ReloadFileCache>>,
    watched_paths: Arc<Mutex<HashSet<PathBuf>>>,
}

fn fingerprint_file(path: &Path) -> Option<u64> {
    use std::io::Read as _;

    let mut file = fs::File::open(path).ok()?;
    let mut hash = crate::web::FNV_OFFSET_BASIS;
    let mut buffer = [0_u8; FINGERPRINT_BUFFER_CAPACITY];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            return Some(hash);
        }
        hash = crate::web::fnv1a(hash, &buffer[..read]);
    }
}

fn fingerprints_for_config(config: &Config) -> HashMap<PathBuf, Option<u64>> {
    let mut fingerprints = HashMap::new();
    for path in &config.blocklist.rpz_paths {
        fingerprints.insert(path.clone(), fingerprint_file(path));
    }
    for tls in &config.tls {
        fingerprints.insert(tls.cert.clone(), fingerprint_file(&tls.cert));
        fingerprints.insert(tls.key.clone(), fingerprint_file(&tls.key));
    }
    fingerprints
}

fn fingerprints_match(
    stored: &HashMap<PathBuf, Option<u64>>,
    current: &HashMap<PathBuf, Option<u64>>,
) -> bool {
    current
        .iter()
        .all(|(path, fingerprint)| stored.get(path) == Some(fingerprint))
}

fn blocklist_config_equal(
    left: &crate::config::BlocklistConfig,
    right: &crate::config::BlocklistConfig,
) -> bool {
    left.rpz_paths == right.rpz_paths && left.rpz_origin == right.rpz_origin
}

fn has_doh_listener(config: &Config) -> bool {
    config
        .listeners
        .iter()
        .any(|listener| listener.protocol == Protocol::Doh)
}

fn build_web_snapshot(config: &Config) -> anyhow::Result<Option<Arc<WebSnapshot>>> {
    if !has_doh_listener(config) {
        return Ok(None);
    }
    config
        .web
        .root
        .as_deref()
        .map(|root| {
            WebSnapshot::load(root)
                .with_context(|| format!("failed to load web root {}", root.display()))
        })
        .transpose()
}

fn web_cache_entry(config: &Config, snapshot: &Option<Arc<WebSnapshot>>) -> Option<WebCacheEntry> {
    let snapshot = snapshot.as_ref()?;
    let root = config.web.root.as_ref()?;
    Some(WebCacheEntry {
        root: root.clone(),
        fingerprint: snapshot.fingerprint().clone(),
        snapshot: snapshot.clone(),
    })
}

fn build_web_snapshot_cached(
    config: &Config,
    cache: &mut Option<WebCacheEntry>,
) -> anyhow::Result<Option<Arc<WebSnapshot>>> {
    let Some(root) = config
        .web
        .root
        .as_deref()
        .filter(|_| has_doh_listener(config))
    else {
        *cache = None;
        return Ok(None);
    };
    if let Some(entry) = cache.as_ref().filter(|entry| entry.root == root) {
        let fingerprint = WebSnapshot::fingerprint_of(root)
            .with_context(|| format!("failed to load web root {}", root.display()))?;
        if fingerprint == entry.fingerprint {
            return Ok(Some(entry.snapshot.clone()));
        }
    }
    let snapshot = WebSnapshot::load(root)
        .with_context(|| format!("failed to load web root {}", root.display()))?;
    *cache = Some(WebCacheEntry {
        root: root.to_path_buf(),
        fingerprint: snapshot.fingerprint().clone(),
        snapshot: snapshot.clone(),
    });
    Ok(Some(snapshot))
}

fn tls_configs_equal(
    left: &[crate::config::TlsConfig],
    right: &[crate::config::TlsConfig],
) -> bool {
    left.len() == right.len()
        && left.iter().zip(right).all(|(left, right)| {
            left.name == right.name && left.cert == right.cert && left.key == right.key
        })
}

struct ListenerUpdate {
    name: String,
    protocol: Protocol,
    address: std::net::SocketAddr,
    query_state: Arc<ListenerQueryState>,
    tls_state: Option<Arc<TlsState>>,
    max_connections: Option<usize>,
    doh_runtime: Option<Arc<ArcSwap<DohRuntimeState>>>,
    dscp: Option<u8>,
}

fn previous_max_connections(config: &Config, update: &ListenerUpdate, fallback: usize) -> usize {
    config
        .listeners
        .iter()
        .find(|listener| {
            listener.name == update.name
                && listener.protocol == update.protocol
                && listener.address == update.address
        })
        .map(|listener| {
            listener
                .limits
                .effective(listener.protocol)
                .max_connections
                .expect("stream connection limit") as usize
        })
        .unwrap_or(fallback)
}

fn warn_unreferenced_tls(config: &Config) {
    let referenced: std::collections::HashSet<&str> = config
        .listeners
        .iter()
        .filter_map(|listener| listener.tls.as_deref())
        .collect();
    for tls in &config.tls {
        if !referenced.contains(tls.name.as_str()) {
            tracing::warn!(
                tls = %tls.name,
                "TLS entry is not referenced by any listener"
            );
        }
    }
}

fn adjust_semaphore(semaphore: &Semaphore, old_limit: usize, new_limit: usize) {
    match new_limit.cmp(&old_limit) {
        std::cmp::Ordering::Greater => semaphore.add_permits(new_limit - old_limit),
        std::cmp::Ordering::Less => {
            semaphore.forget_permits(old_limit - new_limit);
        }
        std::cmp::Ordering::Equal => {}
    }
}

pub async fn run(config: Config) -> anyhow::Result<()> {
    run_with_logging(config, None, None).await
}

pub async fn run_with_logging(
    config: Config,
    config_path: Option<PathBuf>,
    logging_reload: Option<ReloadHandle>,
) -> anyhow::Result<()> {
    warn_unreferenced_tls(&config);
    install_crypto_provider();
    let shutdown = shutdown_signal()?;
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("failed to install SIGHUP handler")?;
    let signature = recursor_signature(&config)?;

    let config_store = Arc::new(ArcSwap::from_pointee(config.clone()));
    let stats = Arc::new(Stats::default());
    metrics::set_global_recorder(crate::metrics::EchoicMetricsRecorder::new(stats.clone()))
        .map_err(|error| anyhow::anyhow!("failed to install metrics recorder: {error}"))?;
    let cache_handle = Arc::new(ArcSwap::from_pointee(
        if config.cache.persistent || config.cache.serve_stale {
            Some(Arc::new(
                PersistentDnsCache::open_for_policy(&config.cache, signature.clone(), true).await,
            ))
        } else {
            None
        },
    ));
    let upstream = UpstreamPacer::new(config.recursor.upstream_limits.clone(), stats.clone());
    let base_resolver = build_recursor_with_pacer(&config, upstream.clone())?;
    let cached_resolver = Arc::new(CachedRecursiveResolver::new(
        base_resolver,
        cache_handle.clone(),
    ));
    let resolver_handle = RecursorHandle::new(cached_resolver);
    let inflight = Arc::new(Semaphore::new(config.server_limits.max_inflight_queries));
    let inflight_store = Arc::new(ArcSwap::from_pointee(inflight));
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let blocklist = RpzPolicy::load(
        &config.blocklist.rpz_paths,
        config.blocklist.rpz_origin.as_deref(),
    )?;

    let web_snapshot = build_web_snapshot(&config)?;

    let mut runtimes: Vec<ListenerRuntime> = Vec::new();
    for listener in &config.listeners {
        let service = QueryService::new(
            resolver_handle.clone(),
            listener,
            stats.clone(),
            inflight_store.clone(),
            &config.server_limits,
            &config.edns,
            &config.chain,
            config.policy.refuse_any,
            config.logging.query_names,
            blocklist.clone(),
        );

        let runtime = if listener.protocol == Protocol::Dot {
            let tls_name = listener.tls.as_deref().expect("validated tls");
            let tls_config = config
                .tls
                .iter()
                .find(|tls| tls.name == tls_name)
                .expect("validated tls");
            let tls_state = TlsState::load(
                &tls_config.cert,
                &tls_config.key,
                listener.protocol,
                &config.security,
            )
            .with_context(|| format!("listener {:?}: failed to load TLS", listener.name))?;
            let tls_state = Arc::new(tls_state);
            match start_dot_listener(listener, service, tls_state.clone()).await {
                Ok(runtime) => runtime,
                Err(error) => {
                    for runtime in &runtimes {
                        runtime.token.cancel();
                        runtime.task.abort();
                    }
                    return Err(
                        error.context(format!("listener {:?}: failed to start DoT", listener.name))
                    );
                }
            }
        } else if listener.protocol == Protocol::Doh {
            let tls_name = listener.tls.as_deref().expect("validated tls");
            let tls_config = config
                .tls
                .iter()
                .find(|tls| tls.name == tls_name)
                .expect("validated tls");
            let tls_state = TlsState::load(
                &tls_config.cert,
                &tls_config.key,
                listener.protocol,
                &config.security,
            )
            .with_context(|| format!("listener {:?}: failed to load TLS", listener.name))?;
            let tls_state = Arc::new(tls_state);
            let max_concurrent_requests = listener
                .limits
                .effective(listener.protocol)
                .max_concurrent_requests
                .expect("DoH request limit") as usize;
            match start_doh_listener(
                listener,
                service,
                tls_state.clone(),
                DohListenerParams {
                    max_concurrent_requests,
                    max_doh_body: config.server_limits.max_doh_body,
                    max_doh_uri: config.server_limits.max_doh_uri,
                    hostname: listener.hostname.clone().expect("validated hostname"),
                    web: web_snapshot.clone(),
                    content_security_policy: config.web.content_security_policy(),
                    ready: ready.clone(),
                },
            )
            .await
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    for runtime in &runtimes {
                        runtime.token.cancel();
                        runtime.task.abort();
                    }
                    return Err(
                        error.context(format!("listener {:?}: failed to start DoH", listener.name))
                    );
                }
            }
        } else {
            match start_listener(listener, service).await {
                Ok(runtime) => runtime,
                Err(error) => {
                    for runtime in &runtimes {
                        runtime.token.cancel();
                        runtime.task.abort();
                    }
                    return Err(error);
                }
            }
        };

        runtimes.push(runtime);
    }

    let runtimes = Arc::new(Mutex::new(runtimes));
    let limiters = Arc::new(ArcSwap::from_pointee(
        runtimes
            .lock()
            .unwrap()
            .iter()
            .map(|runtime| runtime.query_state.load().rate_limiter.clone())
            .collect::<Vec<_>>(),
    ));
    let cleanup_token = CancellationToken::new();
    let cleanup_task = spawn_rate_limiter_cleanup(cleanup_token.clone(), limiters.clone());

    let cache_flush_token = CancellationToken::new();
    let cache_flush_task = tokio::spawn({
        let token = cache_flush_token.clone();
        let config_store = config_store.clone();
        let cache_handle = cache_handle.clone();
        async move {
            loop {
                let delay = config_store.load().cache.flush_interval;
                tokio::select! {
                    _ = token.cancelled() => break,
                    _ = tokio::time::sleep(delay) => {}
                }
                if let Some(cache) = cache_handle.load_full().as_ref().clone()
                    && let Err(error) = cache.flush_async().await
                {
                    tracing::warn!(error = %error, "failed to flush persistent cache");
                }
            }
        }
    });

    let (trigger_tx, trigger_rx) = mpsc::unbounded_channel();
    let watched_paths = config_path
        .as_ref()
        .map(|path| watched_paths(&config, path))
        .unwrap_or_default();
    let recursive_roots = recursive_roots(&config);
    let (watcher, watched_paths) = if config_path.is_some() {
        let (watcher, watched) =
            build_watcher(&watched_paths, &recursive_roots, trigger_tx.clone())?;
        (Some(watcher), watched)
    } else {
        (None, HashSet::new())
    };

    #[cfg(unix)]
    let sighup_task = Some(tokio::spawn({
        let tx = trigger_tx.clone();
        async move {
            while sighup.recv().await.is_some() {
                if tx.send(ReloadTrigger::Signal).is_err() {
                    break;
                }
            }
        }
    }));
    #[cfg(not(unix))]
    let sighup_task: Option<JoinHandle<()>> = None;

    let reload_context = Arc::new(ReloadContext {
        config: config_store.clone(),
        recursor_signature: Mutex::new(signature),
        upstream,
        config_path: config_path.clone(),
        resolver: resolver_handle.clone(),
        cache_handle: cache_handle.clone(),
        inflight: inflight_store.clone(),
        runtimes: runtimes.clone(),
        logging_reload: logging_reload.clone(),
        limiters: limiters.clone(),
        file_cache: Arc::new(Mutex::new(ReloadFileCache {
            blocklist: blocklist.clone(),
            fingerprints: fingerprints_for_config(&config),
            web: web_cache_entry(&config, &web_snapshot),
        })),
        watched_paths: Arc::new(Mutex::new(watched_paths.clone())),
    });

    let reload_task = tokio::spawn(reload_loop(
        reload_context.clone(),
        watcher,
        watched_paths,
        recursive_roots,
        trigger_tx.clone(),
        trigger_rx,
    ));

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        listeners = runtimes.lock().unwrap().len(),
        "echoic started"
    );

    ready.store(true, Ordering::Relaxed);

    let mut health_interval = tokio::time::interval(LISTENER_HEALTH_INTERVAL);
    tokio::pin!(shutdown);
    let listener_failed = loop {
        tokio::select! {
            result = &mut shutdown => {
                result?;
                break false;
            }
            _ = health_interval.tick() => {
                if runtimes.lock().unwrap().iter().any(|runtime| runtime.task.is_finished()) {
                    tracing::error!("listener stopped unexpectedly");
                    break true;
                }
            }
        }
    };
    ready.store(false, Ordering::Relaxed);
    tracing::info!("shutdown requested");
    cleanup_token.cancel();
    cleanup_task.abort();
    let _ = cleanup_task.await;
    cache_flush_token.cancel();
    cache_flush_task.abort();
    let _ = cache_flush_task.await;
    reload_task.abort();
    let _ = reload_task.await;
    if let Some(task) = sighup_task {
        task.abort();
        let _ = task.await;
    }

    for runtime in runtimes.lock().unwrap().iter() {
        runtime.token.cancel();
    }

    let shutdown_grace = config_store.load().server_limits.shutdown_grace;
    let deadline = tokio::time::Instant::now() + shutdown_grace;
    let runtimes = std::mem::take(&mut *runtimes.lock().unwrap());
    for runtime in runtimes {
        let ListenerRuntime {
            name,
            token,
            mut task,
            ..
        } = runtime;
        token.cancel();
        match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                tracing::warn!(listener = %name, error = %error, "listener stopped with an error");
            }
            Ok(Err(error)) => {
                tracing::warn!(listener = %name, error = %error, "listener task failed");
            }
            Err(_) => {
                task.abort();
                let _ = task.await;
                tracing::warn!(
                    listener = %name,
                    grace_ms = shutdown_grace.as_millis(),
                    "listener did not stop within shutdown grace"
                );
            }
        }
    }

    if let Some(cache) = cache_handle.load_full().as_ref().clone()
        && let Err(error) = cache.flush_async().await
    {
        tracing::warn!(error = %error, "failed to flush persistent cache");
    }
    if listener_failed {
        anyhow::bail!("listener stopped unexpectedly");
    }

    let snapshot = stats.snapshot();
    tracing::info!(?snapshot, "echoic stopped");

    Ok(())
}

fn spawn_rate_limiter_cleanup(
    token: CancellationToken,
    limiters: Arc<ArcSwap<Vec<Arc<KeyedRateLimiter>>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(RATE_LIMITER_CLEANUP_INTERVAL);
        loop {
            tokio::select! {
                _ = token.cancelled() => break,
                _ = interval.tick() => {
                    let limiters = limiters.load();
                    for limiter in limiters.iter() {
                        limiter.retain_recent();
                    }
                }
            }
        }
    })
}

async fn reload_loop(
    ctx: Arc<ReloadContext>,
    mut watcher: Option<RecommendedWatcher>,
    mut watched: HashSet<PathBuf>,
    mut recursive: HashSet<PathBuf>,
    tx: mpsc::UnboundedSender<ReloadTrigger>,
    mut rx: mpsc::UnboundedReceiver<ReloadTrigger>,
) {
    let mut dirty = false;
    loop {
        if !dirty {
            match rx.recv().await {
                Some(_) => dirty = true,
                None => break,
            }
            continue;
        }

        tokio::select! {
            Some(trigger) = rx.recv() => {
                if matches!(trigger, ReloadTrigger::File(ref event) if is_watched_event(event, &watched, &recursive))
                    || matches!(trigger, ReloadTrigger::Signal)
                {
                    dirty = true;
                }
            }
            _ = tokio::time::sleep(RELOAD_DEBOUNCE) => {
                dirty = false;
                if watcher.is_some() {
                    match reload_once(&ctx, tx.clone()).await {
                        Ok((new_watcher, new_watched, new_recursive)) => {
                            if new_watcher.is_some() {
                                watcher = new_watcher;
                            }
                            watched = new_watched;
                            recursive = new_recursive;
                        }
                        Err(error) => {
                            tracing::error!(error = %error, "reload failed");
                        }
                    }
                }
            }
        }
    }
}

async fn reload_once(
    ctx: &ReloadContext,
    tx: mpsc::UnboundedSender<ReloadTrigger>,
) -> anyhow::Result<(
    Option<RecommendedWatcher>,
    HashSet<PathBuf>,
    HashSet<PathBuf>,
)> {
    let config_path = ctx
        .config_path
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no configuration path"))?;

    let current_config = ctx.config.load_full();
    let new_config = Config::load(config_path)?;
    warn_unreferenced_tls(&new_config);
    let new_filter = build_filter(&new_config.logging)?;

    let signature = recursor_signature(&new_config)?;
    let recursor_settings_changed = *ctx.recursor_signature.lock().unwrap() != signature;
    let cache_changed = current_config.cache != new_config.cache;
    let recursor_changed = recursor_settings_changed || cache_changed;

    let new_cache = if recursor_changed {
        if new_config.cache.persistent || new_config.cache.serve_stale {
            Some(Arc::new(
                PersistentDnsCache::open_for_policy(&new_config.cache, signature.clone(), false)
                    .await,
            ))
        } else {
            None
        }
    } else {
        None
    };
    let new_cache_handle = recursor_changed
        .then(|| Arc::new(ArcSwap::from_pointee(new_cache.as_ref().map(Arc::clone))));

    let new_resolver = if recursor_changed {
        let base = build_recursor_with_pacer(&new_config, ctx.upstream.clone())?;
        let cache_handle = new_cache_handle
            .clone()
            .unwrap_or_else(|| ctx.cache_handle.clone());
        Some(Arc::new(CachedRecursiveResolver::new(base, cache_handle)))
    } else {
        None
    };

    let current_fingerprints = fingerprints_for_config(&new_config);
    let file_cache_snapshot = ctx.file_cache.lock().unwrap().clone();
    let reuse_blocklist = blocklist_config_equal(&new_config.blocklist, &current_config.blocklist)
        && fingerprints_match(&file_cache_snapshot.fingerprints, &current_fingerprints);
    let reuse_tls = tls_configs_equal(&new_config.tls, &current_config.tls)
        && new_config.security == current_config.security
        && fingerprints_match(&file_cache_snapshot.fingerprints, &current_fingerprints);

    let new_blocklist = if reuse_blocklist {
        file_cache_snapshot.blocklist.clone()
    } else {
        RpzPolicy::load(
            &new_config.blocklist.rpz_paths,
            new_config.blocklist.rpz_origin.as_deref(),
        )?
    };

    let mut web_cache = ctx.file_cache.lock().unwrap().web.clone();
    let web_snapshot = build_web_snapshot_cached(&new_config, &mut web_cache)?;

    let new_paths = watched_paths(&new_config, config_path);
    let new_recursive = recursive_roots(&new_config);
    let rebuild_watcher =
        *ctx.watched_paths.lock().unwrap() != new_paths || !new_recursive.is_empty();
    let (new_watcher, new_watched) = if rebuild_watcher {
        let (watcher, watched) = build_watcher(&new_paths, &new_recursive, tx)?;
        (Some(watcher), watched)
    } else {
        (None, new_paths.clone())
    };

    let (updates, mut listener_changes) = {
        let old_runtimes = ctx.runtimes.lock().unwrap();
        let mut listener_changes = false;
        let mut updates = Vec::new();
        let mut tls_states: HashMap<(String, Protocol), Arc<TlsState>> = HashMap::new();

        for new_listener in &new_config.listeners {
            let old_runtime = old_runtimes.iter().find(|runtime| {
                runtime.name == new_listener.name
                    && runtime.protocol == new_listener.protocol
                    && runtime.address == new_listener.address
            });
            let Some(old_runtime) = old_runtime else {
                tracing::warn!(
                    listener = %new_listener.name,
                    "listener added or identity changed; restart required"
                );
                listener_changes = true;
                continue;
            };

            let old_listener = current_config.listeners.iter().find(|listener| {
                listener.name == new_listener.name
                    && listener.protocol == new_listener.protocol
                    && listener.address == new_listener.address
            });
            let old_limits =
                old_listener.map(|listener| listener.limits.effective(listener.protocol));
            let limits = new_listener.limits.effective(new_listener.protocol);

            let rate_limiter = select_rate_limiter(
                old_limits,
                Some(old_runtime.query_state.load().rate_limiter.clone()),
                &limits,
            );

            let state = ListenerQueryState {
                acl: Arc::new(new_listener.acl.clone()),
                rate_limiter,
                refuse_any: new_config.policy.refuse_any,
                max_udp_payload: new_config.server_limits.max_udp_payload,
                query_timeout: new_config.server_limits.query_timeout,
                idle_timeout: new_config.server_limits.idle_timeout,
                query_names: new_config.logging.query_names,
                require_dot_alpn: new_listener.require_dot_alpn,
                edns_padding_block_size: new_config.edns.padding_block_size,
                edns_padding_random: new_config.edns.padding_random,
                blocklist: new_blocklist.clone(),
                chain_enabled: new_config.chain.enabled,
            };

            let tls_state = if let Some(tls_name) = &new_listener.tls {
                if reuse_tls {
                    old_runtime.tls_state.load().as_ref().clone()
                } else if let Some(state) =
                    tls_states.get(&(tls_name.clone(), new_listener.protocol))
                {
                    Some(state.clone())
                } else {
                    let tls_config = new_config
                        .tls
                        .iter()
                        .find(|tls| tls.name == *tls_name)
                        .expect("validated tls");
                    let state = Arc::new(
                        TlsState::load(
                            &tls_config.cert,
                            &tls_config.key,
                            new_listener.protocol,
                            &new_config.security,
                        )
                        .with_context(|| {
                            format!("listener {:?}: failed to load TLS", new_listener.name)
                        })?,
                    );
                    tls_states.insert((tls_name.clone(), new_listener.protocol), state.clone());
                    Some(state)
                }
            } else {
                None
            };
            let max_connections_limit = if matches!(
                new_listener.protocol,
                Protocol::Tcp | Protocol::Dot | Protocol::Doh
            ) && old_limits
                .is_none_or(|old| old.max_connections != limits.max_connections)
            {
                Some(limits.max_connections.expect("stream connection limit") as usize)
            } else {
                None
            };

            let doh_runtime = if new_listener.protocol == Protocol::Doh {
                let max_concurrent_requests =
                    limits.max_concurrent_requests.expect("DoH request limit") as usize;
                let concurrency = old_runtime
                    .doh_runtime
                    .as_ref()
                    .map(|runtime| runtime.load_full().concurrency.clone())
                    .unwrap_or_else(|| Arc::new(Semaphore::new(max_concurrent_requests)));
                Some(Arc::new(ArcSwap::from_pointee(DohRuntimeState {
                    hostname: new_listener.hostname.clone().unwrap_or_default(),
                    port: new_listener.address.port(),
                    max_concurrent_requests,
                    max_doh_body: new_config.server_limits.max_doh_body,
                    max_doh_uri: new_config.server_limits.max_doh_uri,
                    tcp_notsent_lowat: new_listener.tcp_notsent_lowat(),
                    concurrency,
                    web: web_snapshot.clone(),
                    content_security_policy: new_config.web.content_security_policy(),
                })))
            } else {
                None
            };

            updates.push(ListenerUpdate {
                name: new_listener.name.clone(),
                protocol: new_listener.protocol,
                address: new_listener.address,
                query_state: Arc::new(state),
                tls_state,
                max_connections: max_connections_limit,
                doh_runtime,
                dscp: new_listener.dscp,
            });
        }

        for old_listener in &current_config.listeners {
            let still_present = new_config.listeners.iter().any(|listener| {
                listener.name == old_listener.name
                    && listener.protocol == old_listener.protocol
                    && listener.address == old_listener.address
            });
            if !still_present {
                tracing::warn!(
                    listener = %old_listener.name,
                    "listener removed or identity changed; restart required"
                );
                listener_changes = true;
            }
        }

        (updates, listener_changes)
    };

    let inflight_limit_changed = new_config.server_limits.max_inflight_queries
        != current_config.server_limits.max_inflight_queries;

    if recursor_changed && let Some(cache) = &new_cache {
        cache
            .clear_async()
            .await
            .context("failed to clear persistent cache")?;
    }

    if let Some(handle) = &ctx.logging_reload {
        handle
            .reload(new_filter)
            .map_err(|error| anyhow::anyhow!("failed to reload logging: {error}"))?;
    }

    if recursor_changed {
        ctx.cache_handle.store(Arc::new(new_cache));
    }

    if let Some(resolver) = new_resolver {
        ctx.resolver.store(resolver);
    }
    if inflight_limit_changed {
        let semaphore = ctx.inflight.load_full();
        adjust_semaphore(
            &semaphore,
            current_config.server_limits.max_inflight_queries,
            new_config.server_limits.max_inflight_queries,
        );
    }

    ctx.upstream
        .reconfigure(new_config.recursor.upstream_limits.clone());
    *ctx.recursor_signature.lock().unwrap() = signature;
    ctx.config.store(Arc::new(new_config));

    let mut old_runtimes = ctx.runtimes.lock().unwrap();
    for update in &updates {
        if let Some(runtime) = old_runtimes.iter_mut().find(|runtime| {
            runtime.name == update.name
                && runtime.protocol == update.protocol
                && runtime.address == update.address
        }) {
            runtime.query_state.store(update.query_state.clone());
            runtime.tls_state.store(Arc::new(update.tls_state.clone()));
            if runtime.observe_dscp(update.dscp) {
                tracing::warn!(listener = %update.name, "listener dscp changed; restart required");
                listener_changes = true;
            }
            if let Some(new_limit) = update.max_connections
                && let Some(existing) = &runtime.max_connections
            {
                let old_limit = previous_max_connections(&current_config, update, new_limit);
                adjust_semaphore(&existing.load_full(), old_limit, new_limit);
            }
            if let Some(doh_runtime) = &update.doh_runtime
                && let Some(existing) = &runtime.doh_runtime
            {
                let new_state = doh_runtime.load_full();
                let old_state = existing.load_full();
                adjust_semaphore(
                    &old_state.concurrency,
                    old_state.max_concurrent_requests,
                    new_state.max_concurrent_requests,
                );
                existing.store(new_state);
            }
        }
    }
    let new_limiters: Vec<_> = old_runtimes
        .iter()
        .map(|runtime| runtime.query_state.load().rate_limiter.clone())
        .collect();
    drop(old_runtimes);
    ctx.limiters.store(Arc::new(new_limiters));

    if listener_changes {
        tracing::warn!("listener changes require a restart");
    }
    {
        let mut file_cache = ctx.file_cache.lock().unwrap();
        file_cache.blocklist = new_blocklist.clone();
        file_cache.fingerprints = current_fingerprints.clone();
        file_cache.web = web_cache;
    }
    *ctx.watched_paths.lock().unwrap() = new_watched.clone();
    tracing::info!("configuration reloaded");
    Ok((new_watcher, new_watched, new_recursive))
}

fn select_rate_limiter(
    old_limits: Option<EffectiveListenerLimits>,
    old_limiter: Option<Arc<KeyedRateLimiter>>,
    new_limits: &EffectiveListenerLimits,
) -> Arc<KeyedRateLimiter> {
    if let (Some(old_limits), Some(old_limiter)) = (old_limits, old_limiter)
        && old_limits.qps == new_limits.qps
        && old_limits.burst == new_limits.burst
    {
        return old_limiter;
    }
    Arc::new(keyed_limiter(new_limits.qps, new_limits.burst))
}

pub fn build_filter(logging: &crate::config::LoggingConfig) -> anyhow::Result<EnvFilter> {
    let mut directives = vec![logging.level.clone()];
    if logging.level != "off" {
        let hickory_level = if logging.query_names { "info" } else { "warn" };
        for target in ["hickory_server", "hickory_proto", "hickory_net"] {
            directives.push(format!("{target}={hickory_level}"));
        }
        let resolver_level = if logging.query_names { "info" } else { "error" };
        directives.push(format!("hickory_resolver={resolver_level}"));
        directives.push("rustls::msgs::handshake=error".to_owned());
    }

    EnvFilter::try_new(directives.join(","))
        .map_err(|error| anyhow::anyhow!("failed to build logging filter: {error}"))
}

fn recursor_signature(config: &Config) -> anyhow::Result<String> {
    let mut recursor = config.recursor.clone();
    recursor.upstream_limits = None;
    let root_bytes = config
        .recursor
        .root_hints
        .as_ref()
        .map(|path| fs::read(path).with_context(|| format!("failed to read {}", path.display())))
        .transpose()?;
    let trust_bytes = if config.dnssec.enabled && config.dnssec.validate {
        config
            .dnssec
            .trust_anchor
            .as_ref()
            .map(|path| {
                fs::read(path).with_context(|| format!("failed to read {}", path.display()))
            })
            .transpose()?
    } else {
        None
    };

    let effective_dnssec = if config.dnssec.enabled && config.dnssec.validate {
        config.dnssec.clone()
    } else {
        let mut dnssec = config.dnssec.clone();
        dnssec.trust_anchor = None;
        dnssec
    };

    Ok(format!(
        "{}{:?}{:?}{:?}{:?}{:?}",
        env!("CARGO_PKG_VERSION"),
        recursor,
        effective_dnssec,
        config.cache,
        root_bytes,
        trust_bytes
    ))
}

fn watched_paths(config: &Config, config_path: &Path) -> HashSet<PathBuf> {
    let mut paths = HashSet::new();
    paths.insert(config_path.to_path_buf());
    for tls in &config.tls {
        paths.insert(tls.cert.clone());
        paths.insert(tls.key.clone());
    }
    if let Some(path) = &config.recursor.root_hints {
        paths.insert(path.clone());
    }
    if let Some(path) = &config.dnssec.trust_anchor {
        paths.insert(path.clone());
    }
    for path in &config.blocklist.rpz_paths {
        paths.insert(path.clone());
    }
    paths.extend(config.web.root.iter().cloned());
    paths.into_iter().map(|path| absolute_path(&path)).collect()
}

fn absolute_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn recursive_roots(config: &Config) -> HashSet<PathBuf> {
    config
        .web
        .root
        .iter()
        .map(|path| absolute_path(path))
        .collect()
}

fn build_watcher(
    paths: &HashSet<PathBuf>,
    recursive: &HashSet<PathBuf>,
    tx: mpsc::UnboundedSender<ReloadTrigger>,
) -> anyhow::Result<(RecommendedWatcher, HashSet<PathBuf>)> {
    let watched = paths.clone();
    let watched_for_callback = watched.clone();
    let recursive_for_callback = recursive.clone();
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<Event>| {
            if let Ok(event) = result
                && is_reload_event(&event)
                && event.paths.iter().any(|path| {
                    is_watched_path(path, &watched_for_callback, &recursive_for_callback)
                })
            {
                let _ = tx.send(ReloadTrigger::File(event));
            }
        },
        NotifyConfig::default(),
    )?;

    for root in recursive {
        watcher.watch(root, RecursiveMode::Recursive)?;
    }
    let mut parents = HashSet::new();
    for path in paths {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        if recursive.iter().any(|root| parent.starts_with(root)) {
            continue;
        }
        parents.insert(parent);
    }
    for parent in parents {
        watcher.watch(&parent, RecursiveMode::NonRecursive)?;
    }

    Ok((watcher, watched))
}

fn is_watched_path(path: &Path, watched: &HashSet<PathBuf>, recursive: &HashSet<PathBuf>) -> bool {
    watched.contains(path) || recursive.iter().any(|root| path.starts_with(root))
}

fn is_watched_event(
    event: &Event,
    watched: &HashSet<PathBuf>,
    recursive: &HashSet<PathBuf>,
) -> bool {
    is_reload_event(event)
        && event
            .paths
            .iter()
            .any(|path| is_watched_path(path, watched, recursive))
}

fn is_reload_event(event: &Event) -> bool {
    use notify::EventKind;
    matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    )
}

#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    use arc_swap::ArcSwap;
    use hickory_server::proto::op::Message;
    use hickory_server::proto::rr::{DNSClass, Name, RecordType};
    use tempfile::tempdir;
    use tokio::sync::Semaphore;

    use crate::persistent_cache::{CacheKey, PersistentDnsCache};
    use crate::recursor::build_recursor;

    #[test]
    fn semaphore_adjustment_moves_the_limit_and_converges_after_release() {
        let semaphore = Arc::new(Semaphore::new(2));
        let held = semaphore.clone().try_acquire_owned().expect("permit");
        adjust_semaphore(&semaphore, 2, 4);
        assert_eq!(semaphore.available_permits(), 3);
        adjust_semaphore(&semaphore, 4, 1);
        assert_eq!(semaphore.available_permits(), 0);
        drop(held);
        assert_eq!(semaphore.available_permits(), 1);
    }

    #[tokio::test]
    #[ignore]
    async fn bench_reload_with_large_rpz() {
        use std::time::Instant;

        let directory = tempdir().unwrap();
        let config_path = directory.path().join("echoic.toml");
        let rpz_path = directory.path().join("block.rpz");
        let mut rpz = String::from(
            "$TTL 300\n@ IN SOA localhost. root.localhost. 1 1h 15m 30d 2h\n@ IN NS localhost.\n",
        );
        for index in 0..200_000_usize {
            rpz.push_str(&format!("host{index}.example. CNAME .\n"));
        }
        fs::write(&rpz_path, &rpz).unwrap();
        let config_source = "[logging]\nlevel = \"debug\"\n[dnssec]\nenabled = false\n[blocklist]\nrpz_paths = ['block.rpz']\n[[listeners]]\nname = 'test'\nprotocol = 'udp'\naddress = '127.0.0.1:0'";
        fs::write(&config_path, config_source).unwrap();
        let config = Config::load(&config_path).unwrap();
        let resolver = build_recursor(&config).unwrap();
        let signature = recursor_signature(&config).unwrap();
        let ctx = ReloadContext {
            upstream: UpstreamPacer::new(
                config.recursor.upstream_limits.clone(),
                Arc::new(Stats::default()),
            ),
            config: Arc::new(ArcSwap::from_pointee(config)),
            config_path: Some(config_path),
            recursor_signature: Mutex::new(signature),
            resolver: RecursorHandle::new(resolver),
            cache_handle: Arc::new(ArcSwap::from_pointee(None)),
            inflight: Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(1)))),
            runtimes: Arc::new(Mutex::new(Vec::new())),
            logging_reload: None,
            limiters: Arc::new(ArcSwap::from_pointee(Vec::new())),
            file_cache: Arc::new(Mutex::new(ReloadFileCache {
                blocklist: RpzPolicy::empty(),
                fingerprints: HashMap::new(),
                web: None,
            })),
            watched_paths: Arc::new(Mutex::new(HashSet::new())),
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        {
            let loaded_path = ctx.config_path.clone().unwrap();
            let loaded = Config::load(&loaded_path).unwrap();
            ctx.file_cache.lock().unwrap().blocklist = RpzPolicy::load(
                &loaded.blocklist.rpz_paths,
                loaded.blocklist.rpz_origin.as_deref(),
            )
            .unwrap();
            ctx.file_cache.lock().unwrap().fingerprints = fingerprints_for_config(&loaded);
            *ctx.watched_paths.lock().unwrap() = watched_paths(&loaded, &loaded_path);
        }
        let mut samples = Vec::new();
        for _ in 0..3 {
            let started = Instant::now();
            reload_once(&ctx, tx.clone()).await.unwrap();
            samples.push(started.elapsed().as_millis());
        }
        eprintln!("reload_large_rpz_ms={samples:?}");
    }

    #[test]
    fn recursor_signature_tracks_file_contents_and_read_errors() {
        let directory = tempdir().unwrap();
        let hints = directory.path().join("root.hints");
        fs::write(&hints, include_str!("../assets/root.hints")).unwrap();
        let mut config = Config::from_toml_str(
            "[[listeners]]\nname = 'test'\nprotocol = 'udp'\naddress = '127.0.0.1:0'",
        )
        .unwrap();
        config.recursor.root_hints = Some(hints.clone());
        let initial = recursor_signature(&config).unwrap();
        fs::write(&hints, "changed contents").unwrap();
        assert_ne!(initial, recursor_signature(&config).unwrap());
        fs::remove_file(&hints).unwrap();
        assert!(recursor_signature(&config).is_err());

        let mut disabled = Config::from_toml_str(
            "[dnssec]\nenabled = false\ntrust_anchor = '/nonexistent/root.key'\n[[listeners]]\nname = 'test'\nprotocol = 'udp'\naddress = '127.0.0.1:0'",
        )
        .unwrap();
        let disabled_signature = recursor_signature(&disabled).unwrap();
        disabled.dnssec.trust_anchor = Some("root.key".into());
        assert_eq!(recursor_signature(&disabled).unwrap(), disabled_signature);
    }

    #[test]
    fn web_root_is_watched_as_absolute_path() {
        let mut config = Config::from_toml_str(
            "[[listeners]]\nname = 'test'\nprotocol = 'udp'\naddress = '127.0.0.1:0'",
        )
        .unwrap();
        config.web.root = Some("webroot".into());
        let paths = watched_paths(&config, Path::new("echoic.toml"));
        for path in ["echoic.toml", "webroot"] {
            assert!(paths.contains(&std::path::absolute(path).unwrap()));
        }
        let roots = recursive_roots(&config);
        let root = std::path::absolute("webroot").unwrap();
        assert!(is_watched_path(
            &root.join(".well-known/security.txt"),
            &paths,
            &roots
        ));
        assert!(!is_watched_path(
            &std::path::absolute("webroot-evil").unwrap().join("x.txt"),
            &paths,
            &roots
        ));
    }

    #[tokio::test]
    async fn reload_detects_replaced_root_hints_and_preserves_state_on_failure() {
        let directory = tempdir().unwrap();
        let config_path = directory.path().join("echoic.toml");
        let hints = directory.path().join("root.hints");
        fs::write(&hints, include_str!("../assets/root.hints")).unwrap();
        fs::write(&config_path, "[dnssec]\nenabled = false\n[recursor]\nroot_hints = 'root.hints'\n[[listeners]]\nname = 'test'\nprotocol = 'udp'\naddress = '127.0.0.1:0'").unwrap();
        let config = Config::load(&config_path).unwrap();
        let resolver = build_recursor(&config).unwrap();
        let signature = recursor_signature(&config).unwrap();
        let ctx = ReloadContext {
            upstream: UpstreamPacer::new(
                config.recursor.upstream_limits.clone(),
                Arc::new(Stats::default()),
            ),
            config: Arc::new(ArcSwap::from_pointee(config)),
            config_path: Some(config_path),
            recursor_signature: Mutex::new(signature.clone()),
            resolver: RecursorHandle::new(resolver.clone()),
            cache_handle: Arc::new(ArcSwap::from_pointee(None)),
            inflight: Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(1)))),
            runtimes: Arc::new(Mutex::new(Vec::new())),
            logging_reload: None,
            limiters: Arc::new(ArcSwap::from_pointee(Vec::new())),
            file_cache: Arc::new(Mutex::new(ReloadFileCache {
                blocklist: RpzPolicy::empty(),
                fingerprints: HashMap::new(),
                web: None,
            })),
            watched_paths: Arc::new(Mutex::new(HashSet::new())),
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        fs::write(&hints, "invalid hints").unwrap();
        assert!(reload_once(&ctx, tx.clone()).await.is_err());
        assert!(Arc::ptr_eq(&resolver, &ctx.resolver.current()));
        assert_eq!(*ctx.recursor_signature.lock().unwrap(), signature);
        fs::write(
            &hints,
            format!("{}\n", include_str!("../assets/root.hints")),
        )
        .unwrap();
        reload_once(&ctx, tx).await.unwrap();
        assert!(!Arc::ptr_eq(&resolver, &ctx.resolver.current()));
        assert_ne!(*ctx.recursor_signature.lock().unwrap(), signature);
    }

    #[tokio::test]
    async fn reload_rebuilds_recursor_and_clears_persistent_cache() {
        let directory = tempdir().expect("temporary directory");
        let config_path = directory.path().join("echoic.toml");
        let cache_path = directory.path().join("cache.json");

        let initial = format!(
            r#"
[logging]
level = "off"

[dnssec]
enabled = true
validate = false

[cache]
persistent = true
path = "{}"
max_entries = 100
flush_interval = "1h"
max_ttl = "1h"
stale_ttl = "1h"

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
            cache_path.display()
        );
        std::fs::write(&config_path, &initial).expect("write configuration");
        let config = Config::load(&config_path).expect("load configuration");

        let cache_handle = Arc::new(ArcSwap::from_pointee(Some(Arc::new(
            PersistentDnsCache::new(&config.cache),
        ))));
        let base = build_recursor(&config).expect("build recursor");
        let resolver = RecursorHandle::new(Arc::new(CachedRecursiveResolver::new(
            base,
            cache_handle.clone(),
        )));
        assert!(!resolver.is_validating());

        let loaded = cache_handle.load_full();
        let cache = loaded.as_ref().as_ref().expect("cache");
        let key = CacheKey {
            name: Name::from_ascii("example.com.").expect("name"),
            qtype: RecordType::A,
            qclass: DNSClass::IN,
            dnssec_ok: false,
        };
        cache.insert(key.clone(), Message::query(), SystemTime::now());
        cache.flush().expect("flush cache");
        assert!(cache.get(&key, SystemTime::now()).is_some());

        let inflight = Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(1))));
        let runtimes = Arc::new(Mutex::new(Vec::new()));
        let limiters = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctx = ReloadContext {
            upstream: UpstreamPacer::new(
                config.recursor.upstream_limits.clone(),
                Arc::new(Stats::default()),
            ),
            recursor_signature: Mutex::new(recursor_signature(&config).expect("signature")),
            config: Arc::new(ArcSwap::from_pointee(config.clone())),
            config_path: Some(config_path.clone()),
            resolver: resolver.clone(),
            cache_handle: cache_handle.clone(),
            inflight: inflight.clone(),
            runtimes: runtimes.clone(),
            logging_reload: None,
            limiters: limiters.clone(),
            file_cache: Arc::new(Mutex::new(ReloadFileCache {
                blocklist: RpzPolicy::empty(),
                fingerprints: HashMap::new(),
                web: None,
            })),
            watched_paths: Arc::new(Mutex::new(HashSet::new())),
        };

        let updated = initial.replace("validate = false", "validate = true");
        std::fs::write(&config_path, updated).expect("write configuration");

        reload_once(&ctx, tx.clone()).await.expect("reload");

        assert!(resolver.is_validating());
        let reloaded_loaded = cache_handle.load_full();
        let reloaded_cache = reloaded_loaded.as_ref().as_ref().expect("cache");
        assert!(!Arc::ptr_eq(cache, reloaded_cache));
        cache.insert(key.clone(), Message::query(), SystemTime::now());
        assert!(reloaded_cache.get(&key, SystemTime::now()).is_none());
        assert!(!cache_path.exists());
        reloaded_cache.insert(key.clone(), Message::query(), SystemTime::now());
        let before_resolver = resolver.current();
        let before_cache = cache_handle.load_full();
        let paced = format!(
            "{}\n[recursor.upstream_limits]\nglobal = {{ qps=100, burst=10 }}\nper_server = {{ qps=20, burst=2 }}\nmax_pending=8\nmax_wait='100ms'\n",
            initial.replace("validate = false", "validate = true")
        );
        fs::write(&config_path, paced).unwrap();
        reload_once(&ctx, tx).await.unwrap();
        assert!(Arc::ptr_eq(&before_resolver, &resolver.current()));
        assert!(Arc::ptr_eq(&before_cache, &cache_handle.load_full()));
        assert!(reloaded_cache.get(&key, SystemTime::now()).is_some());
    }

    #[tokio::test]
    async fn failed_reload_preserves_old_state() {
        let directory = tempdir().expect("temporary directory");
        let config_path = directory.path().join("echoic.toml");
        let cache_path = directory.path().join("cache.json");
        let rpz_path = directory.path().join("missing.rpz");

        let initial = format!(
            r#"
[logging]
level = "off"

[dnssec]
enabled = true
validate = false

[cache]
persistent = true
path = "{}"
max_entries = 100
flush_interval = "1h"
max_ttl = "1h"
stale_ttl = "1h"

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
            cache_path.display()
        );
        std::fs::write(&config_path, &initial).expect("write configuration");
        let config = Config::load(&config_path).expect("load configuration");

        let cache_handle = Arc::new(ArcSwap::from_pointee(Some(Arc::new(
            PersistentDnsCache::new(&config.cache),
        ))));
        let base = build_recursor(&config).expect("build recursor");
        let resolver = RecursorHandle::new(Arc::new(CachedRecursiveResolver::new(
            base,
            cache_handle.clone(),
        )));
        let key = CacheKey {
            name: Name::from_ascii("example.com.").expect("name"),
            qtype: RecordType::A,
            qclass: DNSClass::IN,
            dnssec_ok: false,
        };
        {
            let loaded = cache_handle.load_full();
            let cache = loaded.as_ref().as_ref().expect("cache");
            cache.insert(key.clone(), Message::query(), SystemTime::now());
            cache.flush().expect("flush cache");
        }

        let inflight = Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(1))));
        let runtimes = Arc::new(Mutex::new(Vec::new()));
        let limiters = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctx = ReloadContext {
            upstream: UpstreamPacer::new(
                config.recursor.upstream_limits.clone(),
                Arc::new(Stats::default()),
            ),
            recursor_signature: Mutex::new(recursor_signature(&config).expect("signature")),
            config: Arc::new(ArcSwap::from_pointee(config.clone())),
            config_path: Some(config_path.clone()),
            resolver: resolver.clone(),
            cache_handle: cache_handle.clone(),
            inflight: inflight.clone(),
            runtimes: runtimes.clone(),
            logging_reload: None,
            limiters: limiters.clone(),
            file_cache: Arc::new(Mutex::new(ReloadFileCache {
                blocklist: RpzPolicy::empty(),
                fingerprints: HashMap::new(),
                web: None,
            })),
            watched_paths: Arc::new(Mutex::new(HashSet::new())),
        };

        let updated = format!(
            r#"
[logging]
level = "off"

[dnssec]
enabled = true
validate = true

[cache]
persistent = true
path = "{}"
max_entries = 101
flush_interval = "1h"
max_ttl = "1h"
stale_ttl = "1h"

[blocklist]
rpz_paths = ["{}"]

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
            cache_path.display(),
            rpz_path.display()
        );
        std::fs::write(&config_path, updated).expect("write configuration");

        let before_cache = cache_handle.load_full();
        let error = reload_once(&ctx, tx).await.expect_err("reload must fail");
        let _ = error;
        assert!(!resolver.is_validating());
        assert!(!ctx.config.load().dnssec.validate);
        assert!(Arc::ptr_eq(&before_cache, &cache_handle.load_full()));
        let loaded = cache_handle.load_full();
        let cache = loaded.as_ref().as_ref().expect("cache");
        assert!(cache.get(&key, SystemTime::now()).is_some());
        assert!(cache_path.exists());
    }

    #[tokio::test]
    async fn disabling_cache_replaces_the_cache_handle() {
        let directory = tempdir().expect("temporary directory");
        let config_path = directory.path().join("echoic.toml");
        let cache_path = directory.path().join("cache.json");

        let initial = format!(
            r#"
[logging]
level = "off"

[dnssec]
enabled = true
validate = false

[cache]
persistent = true
path = "{}"
max_entries = 100
flush_interval = "1h"
max_ttl = "1h"
stale_ttl = "1h"

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#,
            cache_path.display()
        );
        std::fs::write(&config_path, &initial).expect("write configuration");
        let config = Config::load(&config_path).expect("load configuration");

        let cache_handle = Arc::new(ArcSwap::from_pointee(Some(Arc::new(
            PersistentDnsCache::new(&config.cache),
        ))));
        let base = build_recursor(&config).expect("build recursor");
        let resolver = RecursorHandle::new(Arc::new(CachedRecursiveResolver::new(
            base,
            cache_handle.clone(),
        )));
        let inflight = Arc::new(ArcSwap::from_pointee(Arc::new(Semaphore::new(1))));
        let runtimes = Arc::new(Mutex::new(Vec::new()));
        let limiters = Arc::new(ArcSwap::from_pointee(Vec::new()));
        let (tx, _rx) = mpsc::unbounded_channel();
        let ctx = ReloadContext {
            upstream: UpstreamPacer::new(
                config.recursor.upstream_limits.clone(),
                Arc::new(Stats::default()),
            ),
            recursor_signature: Mutex::new(recursor_signature(&config).expect("signature")),
            config: Arc::new(ArcSwap::from_pointee(config)),
            config_path: Some(config_path.clone()),
            resolver: resolver.clone(),
            cache_handle: cache_handle.clone(),
            inflight,
            runtimes,
            logging_reload: None,
            limiters,
            file_cache: Arc::new(Mutex::new(ReloadFileCache {
                blocklist: RpzPolicy::empty(),
                fingerprints: HashMap::new(),
                web: None,
            })),
            watched_paths: Arc::new(Mutex::new(HashSet::new())),
        };
        assert!(cache_handle.load().is_some());

        let updated = r#"
[logging]
level = "off"

[dnssec]
enabled = true
validate = false

[[listeners]]
name = "test"
protocol = "udp"
address = "127.0.0.1:0"
"#;
        std::fs::write(&config_path, updated).expect("write configuration");

        reload_once(&ctx, tx).await.expect("reload");

        assert!(ctx.cache_handle.load().is_none());
    }

    #[test]
    fn logging_filter_matches_startup_policy() {
        let mut logging = crate::config::LoggingConfig {
            level: "info".to_owned(),
            query_names: false,
        };
        let filter = build_filter(&logging).expect("filter");
        let rendered = filter.to_string();
        assert!(rendered.contains("hickory_resolver=error"), "{rendered}");
        assert!(rendered.contains("hickory_server=warn"), "{rendered}");
        assert!(
            rendered.contains("rustls::msgs::handshake=error"),
            "{rendered}"
        );

        logging.query_names = true;
        let filter = build_filter(&logging).expect("filter");
        let rendered = filter.to_string();
        assert!(rendered.contains("hickory_resolver=info"), "{rendered}");
        assert!(rendered.contains("hickory_server=info"), "{rendered}");
    }

    #[test]
    fn unchanged_limits_reuse_rate_limiter() {
        let old_limits =
            crate::config::ListenerLimits::default().effective(crate::config::Protocol::Udp);
        let limiter = Arc::new(keyed_limiter(old_limits.qps, old_limits.burst));
        let reused = select_rate_limiter(Some(old_limits), Some(limiter.clone()), &old_limits);
        assert!(Arc::ptr_eq(&limiter, &reused));

        let changed = crate::config::EffectiveListenerLimits {
            qps: old_limits.qps + 1,
            ..old_limits
        };
        let replaced = select_rate_limiter(Some(old_limits), Some(limiter.clone()), &changed);
        assert!(!Arc::ptr_eq(&limiter, &replaced));
    }
}

fn shutdown_signal() -> anyhow::Result<impl std::future::Future<Output = anyhow::Result<()>>> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("failed to install SIGTERM handler")?;
    #[cfg(unix)]
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .context("failed to install SIGINT handler")?;
    Ok(async move {
        #[cfg(unix)]
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
        #[cfg(not(unix))]
        tokio::signal::ctrl_c()
            .await
            .context("failed to wait for interrupt signal")?;
        Ok(())
    })
}
