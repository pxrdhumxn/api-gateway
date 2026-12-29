"""HTTP header sanitization for gateway request and response forwarding."""

from __future__ import annotations

from typing import Iterable, Mapping

from django.http import HttpResponse

# Standard RFC 9110 §7.6.1 hop-by-hop headers.
HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)

# Inbound request headers stripped before forwarding to any upstream.
STRIPPED_REQUEST_HEADERS: frozenset[str] = HOP_BY_HOP_HEADERS | frozenset(
    {
        "x-api-key",
        "authorization",
        "cookie",
        "host",
        "content-length",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-real-ip",
        "proxy-connection",
    }
)

# Upstream response headers stripped before returning to the gateway client.
STRIPPED_RESPONSE_HEADERS: frozenset[str] = HOP_BY_HOP_HEADERS | frozenset(
    {
        "set-cookie",
        "www-authenticate",
        "proxy-authenticate",
        "content-length",
        "x-api-key",
        "x-cache",
        "x-request-id",
        "x-accel-redirect",
        "x-sendfile",
        "x-gateway-error",
    }
)

# Header prefixes owned exclusively by the gateway on responses.
STRIPPED_RESPONSE_PREFIXES: tuple[str, ...] = (
    "x-ratelimit-",
    "x-quota-",
    "x-gateway-",
)

BODYLESS_STATUS_CODES: frozenset[int] = frozenset({204, 304})


def _extract_connection_tokens(headers: Iterable[tuple[str, str]]) -> set[str]:
    """Return lowercased header names nominated by ``Connection`` header(s)."""
    nominated: set[str] = set()
    for name, value in headers:
        if name.lower() == "connection":
            for token in value.split(","):
                cleaned = token.strip().lower()
                if cleaned:
                    nominated.add(cleaned)
    return nominated


def sanitize_request_headers(
    inbound_headers: Mapping[str, str],
    *,
    upstream_host_header: str,
) -> dict[str, str]:
    """Build outbound upstream headers from inbound Django request headers."""
    items = list(inbound_headers.items())
    connection_nominated = _extract_connection_tokens(items)
    blocked = STRIPPED_REQUEST_HEADERS | connection_nominated

    outbound: dict[str, str] = {"Host": upstream_host_header}
    has_accept_encoding = False

    for raw_name, value in items:
        lower = raw_name.lower()
        if lower in blocked:
            continue
        # Guard against CRLF header injection.
        if "\r" in raw_name or "\n" in raw_name or "\r" in value or "\n" in value:
            continue
        if lower == "accept-encoding":
            has_accept_encoding = True
        outbound[raw_name] = value

    # Explicitly send Accept-Encoding: identity when client omits it so urllib3
    # does not silently request gzip and confuse content-encoding handling.
    if not has_accept_encoding:
        outbound["Accept-Encoding"] = "identity"

    return outbound


def sanitize_response_headers(raw_header_pairs: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """Filter upstream response headers while preserving repeated end-to-end headers."""
    pairs = list(raw_header_pairs)
    connection_nominated = _extract_connection_tokens(pairs)
    blocked = STRIPPED_RESPONSE_HEADERS | connection_nominated

    result: list[tuple[str, str]] = []
    for raw_name, value in pairs:
        lower = raw_name.lower()
        if lower in blocked:
            continue
        if any(lower.startswith(prefix) for prefix in STRIPPED_RESPONSE_PREFIXES):
            continue
        if "\r" in raw_name or "\n" in raw_name or "\r" in value or "\n" in value:
            continue
        result.append((raw_name, value))
    return result


class GatewayHttpResponse(HttpResponse):
    """HttpResponse subclass that preserves multiple distinct headers with the same name.

    Django's default ``HttpResponse`` stores headers in a case-insensitive dict
    mapping one value per header name. When forwarding upstream responses (e.g.
    multiple ``Link`` or custom headers), we want WSGI to emit each header line.
    """

    def __init__(self, content: bytes = b"", *, status: int = 200, multi_headers: list[tuple[str, str]] | None = None):
        super().__init__(content=content, status=status, content_type=None)
        # Drop Django's auto-injected text/html Content-Type so upstream decides.
        if "Content-Type" in self.headers:
            del self.headers["Content-Type"]
        self._multi_headers: list[tuple[str, str]] = []
        if multi_headers:
            self.add_multi_headers(multi_headers)

    def add_multi_headers(self, pairs: Iterable[tuple[str, str]]) -> None:
        for name, value in pairs:
            if name.lower() == "content-type" or name not in self.headers:
                # First occurrence (and Content-Type) goes into standard headers dict
                # so response["Header-Name"] lookups work; duplicates go to _multi_headers.
                self.headers[name] = value
            else:
                self._multi_headers.append((name, value))

    def items(self):
        # Yield standard Django headers (gateway headers + Content-Type + Content-Length),
        # followed by preserved repeated upstream headers.
        yield from super().items()
        yield from self._multi_headers
