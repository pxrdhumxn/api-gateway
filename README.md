# API Gateway — Developer Platform

A focused, production-minded HTTP API Gateway and Developer Platform built with **Python 3.12**, **Django 5.2 LTS**, **Django REST Framework**, **PostgreSQL 16**, **Redis 7**, **Celery 5.5**, and **urllib3**.

This project demonstrates core backend engineering patterns: owner-scoped multi-user management, SSRF protection with DNS-pinned connections, safe path joining, high-entropy hashed API keys with prompt revocation, atomic Redis Lua rate limiting and UTC daily quotas, conservative opt-in GET response caching, and redacted asynchronous usage analytics.

> **Scope note:** Built as a clean personal portfolio project. Deliberately excludes WebSockets, streaming, arbitrary plugins, billing, and multi-region clustering.

---

## Architecture at a Glance

Two separate Gunicorn/WSGI processes share a common Django domain layer (`gateway/`):

| Service | Local URL | Purpose |
| :--- | :--- | :--- |
| **Dashboard & Management API** (`web`) | `http://localhost:8020` | Developer console UI, owner-scoped `/api/v1/` API, OpenAPI/Swagger UI (`/api/v1/docs/`), Django Admin (`/admin/`). Session auth + CSRF. |
| **Public Gateway Listener** (`gateway`) | `http://localhost:8021` | Public traffic only: `/gateway/<route-slug>/<remaining-path>`. Uses `X-API-Key` header. Management routes are **not mounted** here. |
| **Demo Upstream** (`demo-upstream`) | `http://localhost:8022` | Isolated sample backend with healthy, echo, slow, unstable, cacheable, private, headers, gzip, large, redirect, 204/304, and Vary endpoints. |
| **Worker & Beat** (`worker`, `beat`) | Internal only | Asynchronous Celery ingestion of redacted `UsageRecord` rows + daily retention cleanup. |
| **PostgreSQL & Redis** (`db`, `redis`) | Internal only | Named volumes (`pgdata`, `redisdata`). No unnecessary host ports exposed. |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/LEARNING_GUIDE.md](docs/LEARNING_GUIDE.md) for deep dives.

---

## Quick Start (Windows PowerShell)

1. **Copy environment template (optional for local dev — Compose ships safe local defaults):**
   ```powershell
   Copy-Item .env.example .env
   ```
   *(Edit `.env` if you want custom secrets or ports. Never commit `.env`.)*

2. **Build and start the isolated Docker Compose stack:**
   ```powershell
   docker compose up --build -d
   ```

3. **Run idempotent local demo setup (creates `admin` / `admin`, Demo Upstream, and sample routes):**
   ```powershell
   docker compose exec web python manage.py setup_demo
   ```
   Re-running `setup_demo` never overwrites an existing password and never seeds fake request history.

4. **Generate a demo API key (printed once — plaintext is never stored):**
   ```powershell
   docker compose exec web python manage.py create_api_key --username admin --name "Demo Key" --all-routes --rate-limit 60 --daily-quota 5000
   ```

5. **Open the platform:**
   - Dashboard: http://localhost:8020
   - Management API Docs (Swagger UI): http://localhost:8020/api/v1/docs/
   - OpenAPI Schema: http://localhost:8020/api/v1/schema/
   - Django Admin: http://localhost:8020/admin/
   - Public Gateway Listener: http://localhost:8021/gateway/`<route-slug>`/
   - Demo Upstream (local inspection): http://localhost:8022/api/info

   **Local demo credentials:** username `admin`, password `admin` (both lowercase; created only by `setup_demo`).

---

## Sending Real Requests

Replace `<YOUR_API_KEY>` with the key printed in step 4 (PowerShell example):

```powershell
$headers = @{ "X-API-Key" = "<YOUR_API_KEY>" }
Invoke-RestMethod -Uri "http://localhost:8021/gateway/demo-health/" -Headers $headers
```

Or using `curl.exe`:

```powershell
curl.exe -i "http://localhost:8021/gateway/demo-cache/" -H "X-API-Key: <YOUR_API_KEY>"
```

Generate a small batch of real demonstration traffic (sends real HTTP calls through the live gateway):

```powershell
$env:API_GATEWAY_KEY = "<YOUR_API_KEY>"
docker compose exec -e API_GATEWAY_KEY web python manage.py generate_demo_traffic
Remove-Item Env:API_GATEWAY_KEY
```

---

## Controlling the Demo Upstream (Isolated Local CLI)

The demo upstream exposes **no** unauthenticated HTTP control endpoints. Change `/api/unstable` behavior locally via CLI:

```powershell
# Inspect current state
docker compose exec demo-upstream python demo_upstream/cli.py status

# Simulate 500 errors
docker compose exec demo-upstream python demo_upstream/cli.py set --mode status_500

# Simulate slow responses (3 seconds)
docker compose exec demo-upstream python demo_upstream/cli.py set --mode ok --delay-ms 3000

# Reset to healthy
docker compose exec demo-upstream python demo_upstream/cli.py reset
```

---

## Running Automated Tests

Tests run against real PostgreSQL and Redis inside the isolated Compose network:

```powershell
docker compose exec web pytest
```

*(By default `pytest` runs all unit, SSRF, path safety, API key, header forwarding, real-Redis rate limit/quota, response cache, usage/analytics, and demo-upstream end-to-end tests.)*

---

## Health & Readiness Checks

```powershell
curl.exe http://localhost:8020/healthz
curl.exe http://localhost:8020/readyz
curl.exe http://localhost:8021/healthz
curl.exe http://localhost:8021/readyz
```

---

## Shutdown & Cleanup

Stop containers while keeping database/Redis data:

```powershell
docker compose down
```

Stop and remove all named volumes (full reset):

```powershell
docker compose down -v
```

---

## Limitations & Practical Next Improvements

- **No streaming / WebSockets:** Request and response bodies are read with bounded limits (`MAX_REQUEST_BODY_BYTES` = 1 MiB, `MAX_RESPONSE_BODY_BYTES` = 2 MiB) into memory. Adding streaming proxies would require ASGI/async I/O.
- **Redis durability for rate limits & quotas:** Redis runs with AOF enabled (`--appendonly yes`), which handles normal restarts well, though a catastrophic Redis volume loss resets active counters. For billing-grade metering, use a durable ledger/database outbox.
- **Async usage accounting:** Usage events are queued to Celery without blocking client responses. If the Celery broker is unreachable and `USAGE_SYNC_FALLBACK=false`, events are logged and dropped. A transactional outbox or stream consumer would make accounting lossless.
- **Conservative response cache:** Opt-in per-route GET cache for HTTP `200` only, respecting `no-store`/`private`/`no-cache`/`Set-Cookie` and supporting `Vary` on `Accept`/`Accept-Encoding`. It is not a full RFC 9111 HTTP caching proxy.
- **Single-listener slug namespace:** All users share `/gateway/<slug>/` on port 8021, so slugs are globally unique. Subdomain or org-prefixed routing (`/gateway/<org>/<slug>/`) is the natural multi-tenant evolution.
- **Throughput:** Concurrency is bounded by Gunicorn worker/thread settings and per-process `urllib3` pool sizes. Benchmark with a load generator before claiming production RPS targets.
