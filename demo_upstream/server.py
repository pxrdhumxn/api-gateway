"""Isolated local demo upstream HTTP server (no unauthenticated control endpoints).

Behavior for ``/api/unstable`` is controlled ONLY via the local CLI
(``demo_upstream/cli.py``), which writes to a local state file mounted inside
this container's named volume.
"""

from __future__ import annotations

import gzip
import itertools
import json
import os
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

STATE_FILE = Path(os.environ.get("DEMO_UPSTREAM_STATE_FILE", "/state/control.json"))
HOST = os.environ.get("DEMO_UPSTREAM_HOST", "0.0.0.0")
PORT = int(os.environ.get("DEMO_UPSTREAM_PORT", "8022"))

_counter_lock = threading.Lock()
_cache_counter = itertools.count(1)


def _read_control_state() -> dict:
    try:
        if STATE_FILE.exists():
            return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {"mode": "ok", "delay_ms": 0}


class DemoUpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "DemoUpstream/1.0"

    def log_message(self, format: str, *args) -> None:
        # Keep logs clean and avoid dumping sensitive headers.
        print(f"[demo-upstream] {self.command} {urlsplit(self.path).path} -> {args[1] if len(args) > 1 else ''}", flush=True)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        *,
        content_type: str = "application/json",
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        if status not in {204, 304}:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and status not in {204, 304}:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: dict,
        *,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        data = json.dumps(payload, indent=2).encode("utf-8")
        self._send_bytes(status, data, content_type="application/json; charset=utf-8", extra_headers=extra_headers)

    def _read_bounded_body(self, max_bytes: int = 1_048_576) -> str:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            return ""
        try:
            length = min(int(length_header), max_bytes)
        except ValueError:
            return ""
        if length <= 0:
            return ""
        raw = self.rfile.read(length)
        return raw.decode("utf-8", errors="replace")

    def _dispatch(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        now_iso = datetime.now(timezone.utc).isoformat()

        if path == "/health":
            self._send_json(200, {"status": "healthy", "service": "demo-upstream", "timestamp": now_iso})
            return

        if path == "/api/info":
            self._send_json(
                200,
                {
                    "service": "API Gateway Demo Upstream",
                    "version": "1.0.0",
                    "timestamp": now_iso,
                    "endpoints": [
                        "/health",
                        "/api/echo",
                        "/api/slow?ms=1500",
                        "/api/unstable",
                        "/api/cacheable",
                        "/api/private",
                        "/api/headers",
                        "/api/gzip",
                        "/api/large",
                        "/api/redirect",
                        "/api/no-content",
                        "/api/not-modified",
                        "/api/vary-accept",
                        "/api/vary-unsupported",
                    ],
                },
            )
            return

        if path == "/api/echo" or path.startswith("/api/echo/"):
            body_text = self._read_bounded_body()
            received_headers = {k: v for k, v in self.headers.items()}
            self._send_json(
                200,
                {
                    "method": self.command,
                    "path": path,
                    "query": query,
                    "headers": received_headers,
                    "body": body_text,
                    "timestamp": now_iso,
                },
            )
            return

        if path == "/api/slow" or path.startswith("/api/slow/"):
            try:
                delay_ms = int(query.get("ms", ["1500"])[0])
            except ValueError:
                delay_ms = 1500
            delay_ms = max(0, min(delay_ms, 30_000))
            time.sleep(delay_ms / 1000.0)
            self._send_json(
                200,
                {"status": "completed", "slept_ms": delay_ms, "timestamp": datetime.now(timezone.utc).isoformat()},
            )
            return

        if path == "/api/unstable" or path.startswith("/api/unstable/"):
            state = _read_control_state()
            delay_ms = max(0, min(int(state.get("delay_ms", 0) or 0), 30_000))
            if delay_ms > 0:
                time.sleep(delay_ms / 1000.0)
            mode = str(state.get("mode", "ok")).lower()
            if mode == "status_500":
                self._send_json(500, {"error": "simulated_500", "message": "Configured upstream failure."})
            elif mode == "status_503":
                self._send_json(503, {"error": "simulated_503", "message": "Configured upstream unavailable."})
            elif mode == "status_404":
                self._send_json(404, {"error": "simulated_404", "message": "Upstream resource missing."})
            elif mode == "drop":
                self.close_connection = True
                self.connection.close()
            else:
                self._send_json(200, {"mode": mode, "delay_ms": delay_ms, "timestamp": now_iso})
            return

        if path == "/api/cacheable" or path.startswith("/api/cacheable/"):
            with _counter_lock:
                count = next(_cache_counter)
            self._send_json(
                200,
                {
                    "cacheable": True,
                    "counter": count,
                    "timestamp": now_iso,
                },
                extra_headers=[("Cache-Control", "public, max-age=60")],
            )
            return

        if path == "/api/private" or path.startswith("/api/private/"):
            with _counter_lock:
                count = next(_cache_counter)
            self._send_json(
                200,
                {
                    "cacheable": False,
                    "counter": count,
                    "timestamp": now_iso,
                },
                extra_headers=[
                    ("Cache-Control", "private, no-store"),
                    ("Set-Cookie", "upstream_session=should_be_stripped; HttpOnly"),
                ],
            )
            return

        if path == "/api/headers" or path.startswith("/api/headers/"):
            self._send_json(
                200,
                {"ok": True, "timestamp": now_iso},
                extra_headers=[
                    ("Link", '<https://example.com/a>; rel="next"'),
                    ("Link", '<https://example.com/b>; rel="prev"'),
                    ("X-Demo-Multi", "first"),
                    ("X-Demo-Multi", "second"),
                    ("WWW-Authenticate", 'Basic realm="upstream-secret"'),
                    ("Set-Cookie", "demo_cookie=strip_me; Path=/"),
                    ("X-Cache", "FAKE-FROM-UPSTREAM"),
                    ("X-Request-ID", "spoofed-by-upstream"),
                    ("X-RateLimit-Remaining", "999999"),
                    ("X-Gateway-Secret", "should-be-stripped"),
                ],
            )
            return

        if path == "/api/gzip":
            payload = json.dumps({"compressed": True, "message": "Hello gzip world! " * 20, "timestamp": now_iso}).encode("utf-8")
            compressed = gzip.compress(payload)
            self._send_bytes(
                200,
                compressed,
                content_type="application/json; charset=utf-8",
                extra_headers=[("Content-Encoding", "gzip")],
            )
            return

        if path == "/api/large":
            # ~3 MiB payload to exercise the 2 MiB gateway response size cap.
            body = b"A" * (3 * 1024 * 1024)
            self._send_bytes(200, body, content_type="text/plain; charset=utf-8")
            return

        if path == "/api/redirect":
            self._send_json(
                302,
                {"redirect": True},
                extra_headers=[("Location", "http://169.254.169.254/latest/meta-data/")],
            )
            return

        if path == "/api/no-content":
            self._send_bytes(204, b"")
            return

        if path == "/api/not-modified":
            self._send_bytes(304, b"", extra_headers=[("ETag", '"demo-etag-1"')])
            return

        if path == "/api/vary-accept":
            accept = self.headers.get("Accept", "application/json")
            with _counter_lock:
                count = next(_cache_counter)
            if "text/plain" in accept:
                self._send_bytes(
                    200,
                    f"counter={count} accept={accept}\n".encode("utf-8"),
                    content_type="text/plain; charset=utf-8",
                    extra_headers=[("Vary", "Accept"), ("Cache-Control", "public, max-age=60")],
                )
            else:
                self._send_json(
                    200,
                    {"counter": count, "accept": accept, "timestamp": now_iso},
                    extra_headers=[("Vary", "Accept"), ("Cache-Control", "public, max-age=60")],
                )
            return

        if path == "/api/vary-unsupported":
            with _counter_lock:
                count = next(_cache_counter)
            self._send_json(
                200,
                {"counter": count, "user_agent": self.headers.get("User-Agent", "")},
                extra_headers=[("Vary", "User-Agent"), ("Cache-Control", "public, max-age=60")],
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_GET(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()


def main() -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not STATE_FILE.exists():
        STATE_FILE.write_text(json.dumps({"mode": "ok", "delay_ms": 0}, indent=2), encoding="utf-8")
    server = ThreadingHTTPServer((HOST, PORT), DemoUpstreamHandler)
    print(f"Demo upstream listening on {HOST}:{PORT} (state file: {STATE_FILE})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
