# Echoic configuration reference

Echoic reads one TOML file. The default path is `/etc/echoic/echoic.toml`; `--config` overrides it. Relative `cert`, `key`, `root_hints`, `trust_anchor`, `web.root`, and `rpz_paths` entries resolve against the directory containing the config file. Every table rejects unknown fields. `echoic --check-config` validates structure and semantics without binding sockets and prints `configuration OK` on success.

Durations use a number and unit such as `"10s"`, `"200ms"`, or `"1h 15m"`. Supported units are `ns`, `us`, `ms`, `s`, `m`, `h`, `d`, and `w`, with optional long names.

## Logging

| Key | Default | Meaning |
|---|---|---|
| `level` | `"info"` | Tracing filter level. |
| `query_names` | `false` | Include DNS query names in per-query logs when true. DoH URLs and query strings are never logged. |

## Policy, EDNS, and CHAIN

| Table and key | Default | Meaning |
|---|---|---|
| `policy.refuse_any` | `true` | Refuse QTYPE ANY queries. |
| `edns.padding_block_size` | `128` | Response padding block size in bytes. Must be 0 (disabled) or between 16 and 4096. |
| `edns.padding_random` | `false` | Fill padding with random bytes instead of zeroes. |
| `chain.enabled` | `false` | Answer RFC 7901 CHAIN requests. Requires DNSSEC validation to be enabled. |

Response EDNS records are built from supported options only. Client subnet, cookie, and other unrecognised options are not echoed. TCP keepalive is returned on TCP and DoT only when the client sent the option. Unreachable-authority failures return Extended DNS Error 22.

## Security

| Key | Default | Meaning |
|---|---|---|
| `min_tls_version` | `"1.2"` | Minimum TLS version on DoT and DoH listeners: `"1.2"` or `"1.3"`. |
| `block_small_curves` | `false` | Offer only P-384 classical key exchange when true. Most clients do not offer P-384, so enabling this can break DoT and DoH clients. |
| `post_quantum` | `false` | Offer X25519MLKEM768 first when true. |

## TLS entries

Each `[[tls]]` entry has `name`, `cert`, and `key`. Names must be unique and non-empty. Certificate files use PEM with the leaf first, followed by intermediates. Keys may be PKCS#8, PKCS#1, or SEC1 and must be unencrypted. Every entry referenced by a listener is loaded at startup and on reload. SNI based certificate selection is not implemented, so names must be covered by the referenced certificate SANs.

## Listeners

Each `[[listeners]]` entry has `name`, `protocol`, and `address`. Names must be unique, and no two listeners may share a protocol and address. `address` is a literal socket address; DNS names are not resolved. IPv4 and IPv6 listeners are configured explicitly, so `0.0.0.0` binds IPv4 only and `[::]` binds IPv6.

| Key | Valid on | Meaning |
|---|---|---|
| `acl` | all | Allow and deny CIDR lists. See Access control. |
| `limits.qps`, `limits.burst` | all | Per-IP query rate. Defaults are 100 and 200 on plain listeners, 50 and 100 on encrypted listeners. |
| `limits.max_connections` | TCP, DoT, DoH | Global connection cap per listener. Default 512. |
| `limits.max_concurrent_requests` | DoH | Global in-flight request cap and HTTP/2 streams per connection. Default 128. |
| `tls` | DoT, DoH | Name of a `[[tls]]` entry. Required on DoT and DoH, rejected on plain listeners. |
| `hostname` | DoH | Required bare DNS name without a port. Requests must match it case-insensitively, ignoring a trailing dot and port. |
| `require_dot_alpn` | DoT | Require ALPN `dot` when true. Default false. |
| `tcp_notsent_lowat` | DoH | Linux `TCP_NOTSENT_LOWAT` in bytes, applied to new connections before the TLS handshake. Default 16384, and 0 disables it. |
| `dscp` | all | DSCP value 0 to 63, applied as `dscp << 2`. Omitting it leaves the kernel default. Failures log one warning per listener and startup continues. |

Fields valid for one protocol are errors on another.

### Access control

Deny entries win over allow entries.

- UDP and TCP listeners with an empty ACL allow loopback, RFC1918, and IPv6 ULA sources by default.
- DoT and DoH listeners with an empty ACL allow all sources.
- If both lists are empty, the protocol default applies.
- If only `deny` is set, everything except denied sources is allowed.
- If both are set, a source must match `allow` and must not match `deny`.

IPv4-mapped IPv6 addresses normalize to IPv4 before matching. IPv6 rate-limit keys use the /64 prefix; IPv4 keys use the exact address. Rate limiters, ACLs, and connection caps are per listener. Proxy headers are ignored, so DoH ACLs and rate limits use the direct peer address.

## Recursor

| Key | Default | Meaning |
|---|---|---|
| `root_hints` | embedded | Path to a BIND style root hints file. Startup fails on an empty or invalid file. |
| `deny_server` | Hickory special-use filters | Upstream server CIDRs to refuse. An explicitly empty list disables the filters and suits loopback tests only. |
| `allow_server` | empty | When non-empty, upstream servers must fall in these networks. |
| `deny_answers` | empty | Answer networks to refuse. |
| `response_cache_size` | 1048576 | Hickory response cache entries. |
| `ns_cache_size` | 1024 | Hickory NS cache entries. |
| `recursion_limit` | 24 | Maximum recursion depth. |
| `ns_recursion_limit` | 24 | Maximum NS recursion depth. |
| `qname_minimization` | `"relaxed"` | `"strict"` or `"relaxed"`. |
| `case_randomization` | `true` | Randomize upstream query name case. |
| `edns_payload_len` | 1232 | Upstream query payload size, 512 to 4096. |
| `dscp` | omitted | DSCP mark for upstream sockets. |
| `upstream_limits` | omitted | Optional pacing table. `global = { qps, burst }` is required, `per_server` is optional and defaults to the global quota per IP, `max_pending` bounds waiting sends, and `max_wait` bounds pacing delay (default `"200ms"`). |

## DNSSEC

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | False selects a non-validating debugging mode, logs a warning, and ignores `trust_anchor`. |
| `validate` | `true` | False keeps DNSSEC processing without signature validation. Bogus proofs are not converted to SERVFAIL and AD is never set. |
| `trust_anchor` | Hickory built-in root anchor | Path to a trust anchor file in the format Hickory loads. |
| `nsec3_soft_iteration_limit` | Hickory default (100) | Iterations past this limit downgrade a proof. Must be greater than zero when set. |
| `nsec3_hard_iteration_limit` | Hickory default (500) | Iterations past this limit mark a proof bogus. Must be greater than zero when set and not below the soft limit when both are set. |
| `validation_cache_size` | Hickory default (1048576) | Validation cache entries. |

Validation is fail closed by default. Bogus answers and authority records return SERVFAIL with Extended DNS Error 6 when the client sent EDNS. Bogus additional records are dropped. CD-set queries are still validated. The trust anchor file is only read when validation is enabled.

Omitted numeric DNSSEC fields use Hickory's defaults. The example configurations set the Hickory default values explicitly so minimal and example configs behave identically.

## Cache

Hickory provides memory caches for responses, NS data, and validation. The `cache` table controls an additional Echoic response cache.

| Key | Default | Meaning |
|---|---|---|
| `persistent` | `false` | Opt-in on-disk persistence. When true, `path` is required. |
| `path` | none | Cache file path. |
| `max_entries` | 100000 | Maximum entries. Must be greater than zero. |
| `flush_interval` | `"60s"` | Background flush interval when persistent. Must be greater than zero and at most 86400s. |
| `max_ttl` | `"3600s"` | Maximum entry lifetime copied from response TTLs. Must be greater than zero and at most 86400s. |
| `serve_stale` | `false` | Serve expired entries past their validity window while revalidation fails. Stale answers carry zero TTLs, no AD bit, and a Stale Answer error. |
| `stale_ttl` | `"86400s"` | How long past validity an entry may be served stale. Must be greater than zero and at most 86400s. |

Persistent entries are only written for successful responses. Bogus answers are never cached. Entry validity uses the minimum TTL across answer and authority records, capped by `max_ttl`; additional-section records do not shorten validity. Changing cache settings rebuilds the recursor and clears both cache layers.

## Blocklist and RPZ

| Key | Default | Meaning |
|---|---|---|
| `rpz_paths` | empty | RPZ zone files to load, in order. |
| `rpz_origin` | none | RPZ origin. The zone file `$ORIGIN` wins when present. |

Rules:

- Exact triggers beat wildcards. Among wildcards, the longest matching suffix wins.
- Wildcard triggers match at any depth, so `*.example.com` also matches `a.b.example.com`.
- Conflicting actions for one trigger keep the first definition and log a warning. Duplicate paths are ignored after a warning, and duplicate LocalData records are stored once.
- Multiple LocalData records for one trigger merge into one answer.
- Supported actions follow RPZ conventions: NXDOMAIN, NODATA, passthru, drop, TCP-only, redirect by CNAME target, and local data records.
- CNAME targets in recursive answers are evaluated with the same actions. A matching target replaces the answer.

## Special-use names

Queries for `localhost` and names under it, loopback reverse names, `invalid`, `test`, `onion`, `alt`, `local`, `home.arpa`, and private-address reverse names are answered locally and are not sent upstream. Address queries under `localhost` return the loopback addresses, PTR queries for loopback reverse names return `localhost`, other `localhost` query types return NODATA, and the remaining listed names return NXDOMAIN. RPZ rules do not apply to these names. Example domains such as `example` and `example.com` resolve normally.

## Web root

| Key | Default | Meaning |
|---|---|---|
| `root` | none | Directory served on every DoH listener for paths other than the reserved routes. |
| `content_security_policy` | `default-src 'none'; style-src 'self'` | CSP header value on DoH responses. Must be non-empty printable ASCII. |

When `root` is omitted, `/` serves the embedded landing page and `/assets/landing.css` the embedded stylesheet. When `root` is set, no embedded content is injected: `/` and `/index.html` render the root `index.html` if present (otherwise 404), a directory path serves its `index.html`, and any other path serves the matching file or 404. There is no directory listing. Only `GET` and `HEAD` are served; other methods return 405.

The tree is loaded into memory at startup and on reload. Loading fails for a missing or non-directory root, a file over 10 MiB, a tree over 64 MiB or 10,000 files, a non-regular file, a symlink resolving outside the root, or a non-UTF-8 root `index.html`. Dotfiles and dot-directories such as `.well-known` are included. The reserved routes `/dns-query`, `/healthz`, `/readyz`, and `/metrics` take precedence over files with the same names.

The root `index.html` is rendered per request and may use `{{name}}` or `{{ name }}` placeholders for `hostname`, `udp`, `tcp`, `dot`, `doh`, `total`, `blocked`, `cache_hits`, `cache_misses`, `cache_hit_rate`, `acl_denied`, `rate_limited`, `overloaded`, and `servfail`. Unknown placeholders pass through literally. It is served with `Cache-Control: no-store`. All other files are served verbatim with an ETag and `Cache-Control: public, max-age=300`; matching `If-None-Match` requests receive `304`.

Webroot paths and `/metrics` share the DoH listener admission controls: host validation, ACL, per-IP rate limiting, and the concurrency semaphore.

## Server limits

| Key | Default | Valid range | Meaning |
|---|---|---|---|
| `max_udp_payload` | 1232 | 512 to 4096 | Client UDP response cap. |
| `max_doh_body` | 65535 | 1 to 65535 | Maximum POST body bytes. |
| `max_doh_uri` | 8192 | 1 to 65536 | Maximum raw request URI length in bytes, enforced before decoding. |
| `max_inflight_queries` | 2048 | 1 to the tokio semaphore maximum | Global admitted query cap across listeners. |
| `query_timeout` | `"10s"` | greater than 0, at most `"86400s"` | Hard per-query deadline covering body read and resolution. |
| `idle_timeout` | `"10s"` | greater than 0, at most `"86400s"` | Stream and HTTP connection idle timeout. |
| `shutdown_grace` | `"10s"` | greater than 0, at most `"86400s"` | Drain period on SIGTERM and SIGINT. |

A single request deadline covers DoH body collection and resolution. TLS handshake timeouts are fixed separately at 10 seconds and do not consume the query budget.

Served counters count admitted queries whose DNS response was handed to the transport. ACL denials, rate-limit rejects, and overloads increment their own counters and are not counted as served on any transport. Health checks, webroot requests, and metrics requests are statistics reads and never count as served DNS queries.

## Hot reload

Reloads are transactional: the new configuration and replacement components are built first, and any build failure keeps the old state and logs the error. Stats survive reloads and reset only on process restart.

| Setting | Behavior |
|---|---|
| `logging` | Hot. Updates the tracing filter. |
| `policy`, `edns`, `chain` | Hot. Read from the current snapshot per query. |
| Listener ACLs and rate limits | Hot. Changing a limit resets that listener's rate-limit buckets. |
| Listener connection and concurrency caps | Hot. Existing semaphores are adjusted by the delta. On a decrease, held permits finish naturally, so totals converge to the new limit as they drain. |
| `max_inflight_queries` | Hot. The global semaphore is adjusted by the delta in the same way. |
| `listeners[].tcp_notsent_lowat` | Hot for new DoH connections. Existing connections keep their value. |
| `listeners[].tls`, `hostname` | Hot. TLS and host state rebuild without rebinding. |
| `[tls]` cert and key files | Hot. The validated pair swaps into affected listeners. |
| `[security]` | Hot. TLS state rebuilds on reload. |
| `[recursor]`, `[dnssec]`, root hints, trust anchor | Hot. A new recursor is built and swapped, clearing Hickory caches. `recursor.upstream_limits` only reconfigures pacing in place and does not rebuild. |
| `[cache]` | Hot. A new cache instance replaces the old one and saved entries are discarded unless the full resolver policy is unchanged. |
| `[blocklist]` | Hot. RPZ files reload and swap into each listener. |
| `[web]` | Hot. The root tree is reloaded when a DoH listener exists, and the tree is watched recursively for changes. |
| `max_udp_payload`, `max_doh_body`, `max_doh_uri`, timeouts | Hot. Read from the current snapshot. |
| Listener address, protocol, name, or DSCP changes | Restart required. A warning is logged and the running listener is unchanged. |
| Listener additions or removals | Restart required. A warning is logged. |

Certificate files, root hints, trust anchors, RPZ files, and the webroot tree are watched. TLS handshake state for connections already in progress is preserved until they finish.
