# Learning Guide — Mapping Code to Django & Backend Concepts

This guide maps each file in **API Gateway** to the Python, Django, and distributed-systems concepts it demonstrates.

## 1. Dual Entrypoints & Settings
- [`config/settings.py`](../config/settings.py) — Environment-driven Django settings (`DATABASE_URL` parsing, strict `AUTH_PASSWORD_VALIDATORS`, separate middleware and `ROOT_URLCONF` based on `DJANGO_PROCESS_ROLE`).
- [`config/wsgi_management.py`](../config/wsgi_management.py) & [`config/urls_management.py`](../config/urls_management.py) — Traditional Django web/API stack on port 8020.
- [`config/wsgi_gateway.py`](../config/wsgi_gateway.py) & [`config/urls_gateway.py`](../config/urls_gateway.py) — Minimal low-overhead proxy listener on port 8021 with JSON-only `handler404`/`handler500`.

**Concept to notice:** Sharing one Django ORM/domain package across two separate processes keeps business rules DRY while enforcing strict route separation.

## 2. Data Modeling & Validation
- [`gateway/models.py`](../gateway/models.py) — Foreign keys, `ManyToManyField`, `UniqueConstraint`, composite `indexes`, `clean()` validation, `config_version` bumping on `save()`, and safe `SET_NULL` snapshots in `UsageRecord` so deleting a key or route doesn't destroy historical analytics.
- [`gateway/admin.py`](../gateway/admin.py) — Customizing Django Admin (`exclude = ("key_hash",)`, read-only telemetry table).

## 3. Security Engineering
- [`gateway/ssrf.py`](../gateway/ssrf.py) — URL parsing with `urllib.parse.urlsplit`, IP classification with `ipaddress`, DNS resolution, IPv4-mapped IPv6 unwrapping, and preventing **DNS rebinding (TOCTOU)** by subclassing `urllib3` `HTTPConnection._new_conn()` and passing the validated IP via `contextvars.ContextVar`.
- [`gateway/path_safety.py`](../gateway/path_safety.py) — Why checking `RAW_URI` matters over normalized `PATH_INFO`, iterative percent-decoding, and `assert_same_origin()`.
- [`gateway/security.py`](../gateway/security.py) — Why **HMAC-SHA256 + secret pepper** is ideal for high-entropy random API keys (256 bits) whereas **PBKDF2/Argon2** is required for low-entropy user passwords, plus `hmac.compare_digest` for constant-time comparison.
- [`gateway/headers.py`](../gateway/headers.py) — RFC 9110 hop-by-hop header removal, stripping spoofed proxy/credential headers, and extending `HttpResponse` to emit repeated headers.

## 4. Redis Concurrency & Caching
- [`gateway/rate_limit.py`](../gateway/rate_limit.py) — Why read-then-write in Python causes race conditions under concurrent requests, and how a single **Redis Lua script** makes check-and-increment strictly atomic across Gunicorn workers.
- [`gateway/config_cache.py`](../gateway/config_cache.py) & [`gateway/signals.py`](../gateway/signals.py) — Cache-aside pattern with Django signals (`post_save`, `post_delete`, `m2m_changed`, `pre_save` slug tracking) for instant invalidation on revocation or config edits.
- [`gateway/response_cache.py`](../gateway/response_cache.py) — Version-keyed cache partitioning, `Cache-Control` directive parsing, safe `Vary` handling, and why `HEAD` must never poison `GET` cache entries.

## 5. HTTP Forwarding Mechanics
- [`gateway/proxy.py`](../gateway/proxy.py) — Bounded connection pools, separate connect/read timeouts, disabling redirects/retries, incremental bounded body reading (`MAX_RESPONSE_BODY_BYTES`), and `decode_content=False` for `Content-Encoding` integrity.
- [`gateway/views_gateway.py`](../gateway/views_gateway.py) — Readable, linear 10-step request pipeline mapping failures to exact HTTP status codes.

## 6. Celery, Telemetry & Analytics
- [`gateway/usage.py`](../gateway/usage.py) — Redacted event payloads, idempotent `get_or_create` deduplication by `request_id`, PostgreSQL `percentile_cont(0.95)` SQL inside Django, and clean empty states.
- [`gateway/tasks.py`](../gateway/tasks.py) — `@shared_task` with `ignore_result=True` and scheduled retention pruning via Celery Beat.

## 7. DRF Management API & Dashboard UI
- [`management_api/serializers.py`](../management_api/serializers.py) & [`management_api/views.py`](../management_api/views.py) — Owner-scoped `get_queryset()`, `IsOwner` object permission, cross-owner foreign-key rejection, `drf-spectacular` OpenAPI generation, and a route-scoped playground proxy endpoint (no arbitrary URL fetching).
- [`dashboard/views.py`](../dashboard/views.py) — Server-rendered Django views, `get_object_or_404(..., owner=request.user)` everywhere, POST-only destructive/toggle actions with CSRF, and session pop-on-read for one-time API key reveal.
- [`dashboard/static/dashboard/js/app.js`](../dashboard/static/dashboard/js/app.js) — Zero-dependency SVG charting, clipboard copy helpers, safe `textContent` rendering (XSS prevention), and keeping secrets in JS memory only.

## 8. Suggested Next Exercises for Learning
1. Add a **transactional outbox** table for guaranteed usage-event delivery during broker outages.
2. Add **per-route rate limits** in addition to per-key limits.
3. Add **circuit breaker** state in Redis when an upstream fails repeatedly.
4. Load-test with `locust` or `hey` and compare thread-based Gunicorn against an async ASGI implementation.
