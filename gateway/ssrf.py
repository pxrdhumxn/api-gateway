"""SSRF validation and DNS-pinned urllib3 connection pooling.

Key protections:
1. Only ``http`` and ``https`` URLs with no embedded credentials or fragments.
2. Blocks loopback, private, link-local, multicast, reserved, unspecified,
   cloud metadata hosts/IPs, and IPv4-mapped private IPv6 addresses.
3. Explicit local-development exception list (``ALLOWED_INTERNAL_UPSTREAMS``)
   matched strictly on ``hostname:port``.
4. Resolves DNS once, validates EVERY returned IP, and pins the actual TCP
   connection to a validated IP via custom ``urllib3`` connection classes while
   preserving ``Host``, TLS certificate verification, and SNI.
"""

from __future__ import annotations

import contextvars
import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlsplit

from django.conf import settings
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.poolmanager import PoolManager
from urllib3.util import connection as urllib3_connection

# Known cloud metadata hostnames blocked even before DNS resolution.
BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
        "instance-data",
    }
)

# Extra explicit metadata/CGNAT networks not always covered by is_private alone.
EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("169.254.169.254/32"),  # AWS/GCP/Azure IMDS
    ipaddress.ip_network("169.254.170.2/32"),    # AWS ECS task metadata
    ipaddress.ip_network("100.64.0.0/10"),       # Carrier-grade NAT (RFC 6598)
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IMDS IPv6
)

# Thread/request-scoped validated IP passed directly into _new_conn().
_pinned_ip_var: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "gateway_pinned_ip",
    default=None,
)


class SSRFError(ValueError):
    """Raised when an upstream URL or resolved address fails SSRF policy."""


@dataclass(frozen=True)
class ValidatedUpstream:
    scheme: str
    hostname: str
    port: int
    host_header: str
    base_path: str
    pinned_ip: str
    all_ips: tuple[str, ...]
    allowlisted: bool


def _get_allowed_internal(allowed_internal: Iterable[str] | None) -> frozenset[str]:
    if allowed_internal is not None:
        return frozenset(entry.strip().lower() for entry in allowed_internal if entry.strip())
    return getattr(settings, "ALLOWED_INTERNAL_UPSTREAMS", frozenset())


def _is_port_default(scheme: str, port: int) -> bool:
    return (scheme == "http" and port == 80) or (scheme == "https" and port == 443)


def build_host_header(scheme: str, hostname: str, port: int) -> str:
    """Build RFC-compliant Host header preserving brackets for IPv6 literals."""
    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    if _is_port_default(scheme, port):
        return formatted_host
    return f"{formatted_host}:{port}"


def is_ip_blocked(raw_ip: str) -> tuple[bool, str]:
    """Return ``(blocked, reason)`` for an IPv4 or IPv6 address string."""
    # Strip IPv6 zone identifier if present (e.g. fe80::1%eth0).
    cleaned = raw_ip.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True, f"Invalid IP address: {raw_ip!r}"

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254).
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        mapped_blocked, mapped_reason = is_ip_blocked(str(addr.ipv4_mapped))
        if mapped_blocked:
            return True, f"IPv4-mapped blocked address ({mapped_reason})"
        addr = addr.ipv4_mapped

    if addr.is_unspecified:
        return True, "Unspecified address is blocked."
    if addr.is_loopback:
        return True, "Loopback address is blocked."
    if addr.is_link_local:
        return True, "Link-local address is blocked."
    if addr.is_multicast:
        return True, "Multicast address is blocked."
    if addr.is_reserved:
        return True, "Reserved address is blocked."
    if addr.is_private:
        return True, "Private address is blocked."

    for network in EXTRA_BLOCKED_NETWORKS:
        if addr in network:
            return True, f"Address in blocked network {network}."

    # Final safeguard: Python's is_global must be True for non-allowlisted upstreams.
    if not addr.is_global:
        return True, "Non-global address is blocked."

    return False, ""


def validate_base_url_syntax(base_url: str) -> tuple[str, str, int, str]:
    """Validate URL syntax without DNS resolution.

    Returns ``(scheme, hostname_lower, port, normalized_base_path)``.
    """
    if not base_url or not isinstance(base_url, str):
        raise SSRFError("Base URL is required.")
    raw = base_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise SSRFError("Base URL must not contain whitespace or control characters.")

    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFError("Base URL must use http:// or https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SSRFError("Embedded credentials in base URL are not allowed.")
    if parsed.fragment:
        raise SSRFError("Fragments are not allowed in upstream base URL.")
    if parsed.query:
        raise SSRFError("Query strings are not allowed in upstream base URL.")
    if not parsed.hostname:
        raise SSRFError("Base URL must include a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFError("Base URL contains an invalid port.") from exc

    if port is None:
        port = 80 if scheme == "http" else 443
    if not (1 <= port <= 65535):
        raise SSRFError("Base URL port must be between 1 and 65535.")

    hostname = parsed.hostname.lower().rstrip(".")
    if not hostname:
        raise SSRFError("Base URL hostname is empty.")

    # Normalize base path (strip trailing slash, reject traversal segments).
    base_path = parsed.path or ""
    if "\\" in base_path or ".." in base_path.split("/"):
        raise SSRFError("Base URL path must not contain traversal segments or backslashes.")
    base_path = base_path.rstrip("/")

    return scheme, hostname, port, base_path


def is_allowlisted_host_port(
    hostname: str,
    port: int,
    allowed_internal: Iterable[str] | None = None,
) -> bool:
    """Exact case-insensitive ``host:port`` match for explicit dev exceptions."""
    allowlist = _get_allowed_internal(allowed_internal)
    if not allowlist:
        return False
    formatted = f"[{hostname.lower()}]:{port}" if ":" in hostname else f"{hostname.lower()}:{port}"
    return formatted in allowlist


def resolve_host_ips(hostname: str, port: int) -> list[str]:
    """Resolve hostname via OS DNS and return deduplicated IP strings."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for upstream host {hostname!r}.") from exc

    ips: list[str] = []
    seen: set[str] = set()
    for _family, _type, _proto, _canonname, sockaddr in infos:
        ip = sockaddr[0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    if not ips:
        raise SSRFError(f"Upstream host {hostname!r} resolved to no IP addresses.")
    return ips


def validate_and_resolve_upstream(
    base_url: str,
    *,
    allowed_internal: Iterable[str] | None = None,
    check_dns: bool = True,
) -> ValidatedUpstream:
    """Validate base URL syntax, DNS results, and SSRF policy.

    Returns a ``ValidatedUpstream`` containing the pinned IP address to connect to.
    """
    scheme, hostname, port, base_path = validate_base_url_syntax(base_url)
    host_header = build_host_header(scheme, hostname, port)
    allowlisted = is_allowlisted_host_port(hostname, port, allowed_internal)

    # Always block known cloud metadata hostnames regardless of allowlist.
    if hostname in BLOCKED_HOSTNAMES:
        raise SSRFError(f"Upstream hostname {hostname!r} is explicitly blocked.")

    if not check_dns:
        return ValidatedUpstream(
            scheme=scheme,
            hostname=hostname,
            port=port,
            host_header=host_header,
            base_path=base_path,
            pinned_ip="",
            all_ips=(),
            allowlisted=allowlisted,
        )

    # Handle literal IPs directly (including IPv4-mapped IPv6).
    resolved_ips: list[str]
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        resolved_ips = resolve_host_ips(hostname, port)

    if not allowlisted:
        for ip in resolved_ips:
            blocked, reason = is_ip_blocked(ip)
            if blocked:
                raise SSRFError(
                    f"Upstream {hostname}:{port} resolved to blocked address {ip}: {reason}"
                )

    return ValidatedUpstream(
        scheme=scheme,
        hostname=hostname,
        port=port,
        host_header=host_header,
        base_path=base_path,
        pinned_ip=resolved_ips[0],
        all_ips=tuple(resolved_ips),
        allowlisted=allowlisted,
    )


def set_pinned_ip(ip: str) -> contextvars.Token[str | None]:
    return _pinned_ip_var.set(ip)


def reset_pinned_ip(token: contextvars.Token[str | None]) -> None:
    _pinned_ip_var.reset(token)


def _get_or_validate_ip(host: str, port: int) -> str:
    pinned = _pinned_ip_var.get()
    if pinned:
        return pinned
    # Fallback safety: never open an unvalidated socket even if called outside proxy context.
    validated = validate_and_resolve_upstream(f"http://{host}:{port}")
    return validated.pinned_ip


class PinnedHTTPConnection(HTTPConnection):
    """HTTPConnection that connects directly to a pre-validated IP address."""

    def _new_conn(self) -> socket.socket:
        target_ip = _get_or_validate_ip(self.host, self.port)
        extra_kw: dict = {}
        if self.source_address:
            extra_kw["source_address"] = self.source_address
        if self.socket_options:
            extra_kw["socket_options"] = self.socket_options
        return urllib3_connection.create_connection(
            (target_ip, self.port),
            self.timeout,
            **extra_kw,
        )


class PinnedHTTPSConnection(HTTPSConnection):
    """HTTPSConnection pinning TCP to a validated IP while keeping TLS SNI/cert verification."""

    def _new_conn(self) -> socket.socket:
        target_ip = _get_or_validate_ip(self.host, self.port)
        extra_kw: dict = {}
        if self.source_address:
            extra_kw["source_address"] = self.source_address
        if self.socket_options:
            extra_kw["socket_options"] = self.socket_options
        return urllib3_connection.create_connection(
            (target_ip, self.port),
            self.timeout,
            **extra_kw,
        )


class PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = PinnedHTTPConnection


class PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = PinnedHTTPSConnection


def create_pinned_pool_manager(*, num_pools: int = 32, maxsize: int = 16) -> PoolManager:
    """Create a bounded urllib3 PoolManager that pins DNS-validated IPs and verifies TLS."""
    manager = PoolManager(
        num_pools=num_pools,
        maxsize=maxsize,
        block=True,
        cert_reqs="CERT_REQUIRED",
    )
    manager.pool_classes_by_scheme = {
        "http": PinnedHTTPConnectionPool,
        "https": PinnedHTTPSConnectionPool,
    }
    return manager
