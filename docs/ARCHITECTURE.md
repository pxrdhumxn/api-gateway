# Architecture Guide

## Process Model & Isolation

API Gateway runs as **two separate WSGI processes** backed by a single shared Django domain package (`gateway/`):

```mermaid
flowchart LR
    Dev["Developer Browser / API Client"] -->|":8020 (Session + CSRF)"| Web["web (Gunicorn)\nconfig.wsgi_management"]
    Client["API Consumer"] -->|":8021 (X-API-Key)"| Gw["gateway (Gunicorn)\nconfig.wsgi_gateway"]
    Web --> PG[("PostgreSQL 16")]
    Web --> Redis[("Redis 7 (DB 0)")]
    Web -->|"Playground proxy\n(internal only)"| Gw
    Gw --> Redis
    Gw --> PG
    Gw -->|"DNS-pinned urllib3"| Upstream["Configured Upstreams\n(incl. demo-upstream:8022)"]
    Gw -.->|"Celery task (DB 1)"| Worker["worker (Celery)"]
    Beat["beat (Celery)"] -.->|"Daily retention"| Worker
    Worker --> PG
```

### Why separate entrypoints?
- **Smaller attack surface on port 8021:** `config.urls_gateway` literally does not include `/admin/`, `/api/v1/`, or dashboard views. Middleware omits sessions, CSRF, and messages.
- **Independent scaling & timeouts:** Public gateway traffic can run with different Gunicorn worker/thread counts (`2 workers × 8 threads`) than the management console (`2 workers × 4 threads`).
- **Limits of this process model:** Because Gunicorn is synchronous threaded WSGI, slow upstreams hold a worker thread until `read_timeout_ms` expires. Bounded timeouts and connection pools (`GATEWAY_POOL_NUM_POOLS × GATEWAY_POOL_MAXSIZE`) prevent unbounded resource exhaustion, though high-concurrency long-polling would benefit from an async proxy (e.g. `httpx`/ASGI or Envoy/NGINX).

### Public Route Namespace Choice
Routes live at `http://localhost:8021/gateway/<route-slug>/<remaining-path>`. Because all users share a single gateway listener without per-user subdomains, **`slug` is globally unique** across all users. This keeps URLs short, readable, and unambiguous when testing locally on `localhost:8021`.

---

## Gateway Request Lifecycle (Exact Order)

Every request to `/gateway/<slug>/...` executes these 10 ordered steps in `gateway/views_gateway.py`:

```mermaid
flowchart TD
    S1["1. Generate Request ID (UUIDv4)"] --> S2["2. Route Lookup (Redis cache -> PG)"]
    S2 -->|"missing/disabled"| E404["404 route_not_found"]
    S2 --> S3["3. API Key Auth (X-API-Key header)"]
    S3 -->|"missing/invalid/revoked/expired"| E401["401 Unauthorized"]
    S3 --> S4["4. Route Permission & HTTP Method"]
    S4 -->|"not assigned / wrong owner"| E403["403 Forbidden"]
    S4 -->|"disallowed verb"| E405["405 + Allow header"]
    S4 --> S5["5. Path Safety & Request Size Cap"]
    S5 -->|"traversal / encoded bypass"| E400["400 invalid_path"]
    S5 -->|"body > 1 MiB"| E413["413 payload_too_large"]
    S5 --> S6["6. Atomic Redis Rate Limit & Daily Quota"]
    S6 -->|"Redis down"| E503["503 fail-closed"]
    S6 -->|"limit/quota hit"| E429["429 + Retry-After"]
    S6 --> S7{"7. Eligible GET Cache?"}
    S7 -->|"HIT"| R_HIT["Return cached response (X-Cache: HIT)"]
    S7 -->|"MISS / BYPASS"| S8["8. SSRF Check + DNS-Pinned Upstream Call"]
    S8 -->|"timeout"| E504["504 upstream_timeout"]
    S8 -->|"conn/SSL/size error"| E502["502 upstream_error"]
    S8 --> S9["9. Sanitize Headers & Cache Write"]
    S9 --> S10["10. Async Celery Usage Record"]
    R_HIT --> S10
```

### Why this order matters
1. **Request ID first** guarantees every response and every error log shares a correlation UUID.
2. **Route lookup before auth** returns `404` for unknown routes without wasting HMAC verification or Redis auth lookups on scanner noise.
3. **Auth before permissions and cache** ensures revoked or expired keys are rejected **immediately** even when a cached `GET` response exists.
4. **Rate limits before cache & upstream** ensures abusive traffic cannot hammer cache memory or upstream services for free.
5. **Path & body validation before upstream** blocks traversal, encoded slashes, and oversized payloads before any socket opens.
6. **Usage recording last** captures accurate total gateway duration, separate upstream duration, final HTTP status, cache status, and byte count.

---

## Security Controls

### SSRF Protection (`gateway/ssrf.py`)
- Rejects non-HTTP(S) schemes, embedded credentials (`user:pass@host`), fragments, query strings in base URL, and invalid ports.
- Blocks loopback, private, link-local, multicast, reserved, unspecified, carrier-grade NAT (`100.64.0.0/10`), cloud metadata hostnames/IPs (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), and IPv4-mapped private IPv6 addresses (`::ffff:127.0.0.1`).
- Explicit local dev exceptions live strictly in `ALLOWED_INTERNAL_UPSTREAMS` matched on exact `hostname:port`.
- Resolves DNS once per request, validates **all** returned IPs, and pins the actual TCP socket inside a custom `urllib3` `HTTPConnection`/`HTTPSConnection` subclass (`_new_conn`) via a request-scoped `ContextVar`. TLS certificate verification and SNI still use the original hostname, and `Host` preserves the upstream authority.
- Redirects are disabled (`redirect=False`) so an upstream cannot bounce the gateway to `169.254.169.254`.

### Path Safety (`gateway/path_safety.py`)
- Reads Gunicorn's raw `RAW_URI` before Django decodes percent-encoding.
- Rejects `..`, `.`, `//`, `\`, null bytes, control chars, `%2f`, `%5c`, `%00`, and iteratively decodes (up to 3 rounds) to catch double/triple-encoded traversal (`%252e%252e`).
- Asserts `urlsplit(final_url)` has the exact same `scheme` and `netloc` as the configured service `base_url`.

### API Key Storage & Invalidation (`gateway/security.py`, `gateway/config_cache.py`, `gateway/signals.py`)
- Format: `agw_<12-hex-lookup-id>_<43-char-urlsafe-secret>` (256 bits CSPRNG entropy).
- Only `key_prefix` and `HMAC-SHA256(API_KEY_PEPPER, raw_key)` are persisted.
- Constant-time comparison via `hmac.compare_digest`.
- Accepted via `X-API-Key` header only (query strings ignored).
- Config snapshots in Redis carry a 60s TTL **and** are deleted immediately on model `save`/`delete` and `m2m_changed` signals. `expires_at` is re-evaluated against UTC `now()` on every request.

### Header Hygiene (`gateway/headers.py`)
- Strips inbound RFC 9110 hop-by-hop headers **plus** any headers nominated by the `Connection` header.
- Strips inbound `X-API-Key`, `Authorization`, `Cookie`, `Host`, `Forwarded`, `X-Forwarded-*`, and `X-Real-IP`.
- Strips upstream `Set-Cookie`, `WWW-Authenticate`, `Proxy-Authenticate`, hop-by-hop headers, `X-Cache`, `X-Request-ID`, `X-RateLimit-*`, `X-Quota-*`, `X-Gateway-*`, and `X-Accel-Redirect`/`X-Sendfile`.
- Preserves repeated end-to-end upstream headers (e.g. multiple `Link` headers) via `GatewayHttpResponse`.
- Requests upstream with `Accept-Encoding: identity` when omitted by the client and reads with `decode_content=False` so `Content-Encoding` and `Content-Length` always stay consistent.

---

## Rate Limiting & Daily Quotas (`gateway/rate_limit.py`)

A single atomic Redis Lua script checks and increments both buckets in one round-trip:
- `rl:min:<key_id>:<YYYYMMDDHHMM>` (TTL 120s)
- `rl:day:<key_id>:<YYYYMMDD>` (TTL 90,000s, UTC midnight boundary)

**Counting policy:**
- Every authenticated, authorized, method-allowed request counts **1** unit against both limits (including cache hits and upstream errors/timeouts).
- Requests rejected earlier (`404`, `401`, `403`, `405`, `400`, `413`) do not consume quota.
- Rejected `429` requests do not increment counters further.
- Redis unavailability fails closed with HTTP `503`.

---

## Response Caching (`gateway/response_cache.py`)

- Opt-in per route (`cache_enabled=True`).
- `GET` requests with HTTP `200` upstream responses only. `HEAD` never reads or overwrites `GET` cache entries.
- Skips responses with `Set-Cookie`, `Cache-Control: no-store / private / no-cache / max-age=0`, bodies > 512 KiB, `Vary: *`, or any `Vary` header outside `Accept` and `Accept-Encoding`.
- Cache key is SHA-256 of `(v1, api_key_id, route_id, route_config_version, service_config_version, path, raw_query, accept, accept_encoding)`. Updating a route or its parent service increments `config_version`, automatically invalidating stale cache entries.

---

## Usage Recording & Analytics (`gateway/usage.py`, `gateway/tasks.py`)

- Redacts raw API keys, query values, cookies, request bodies, and response bodies before leaving the gateway view.
- Deduplicated via `UsageRecord.request_id` (`unique=True`) and `get_or_create`.
- Dispatched asynchronously to Celery so DB latency doesn't block proxied API responses.
- Broker outages drop telemetry events (with warning log containing only `request_id`) unless `USAGE_SYNC_FALLBACK=true`.
- Analytics use real PostgreSQL aggregations including `percentile_cont(0.95)` for p95 latency.
