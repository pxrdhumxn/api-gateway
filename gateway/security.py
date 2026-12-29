"""API key generation, HMAC-SHA256 hashing, and constant-time verification.

Format: ``agw_<12-hex-lookup-id>_<43-char-urlsafe-secret>``
- ``key_prefix`` stored in DB: ``agw_<12-hex-lookup-id>`` (safe to display/log).
- ``key_hash`` stored in DB: HMAC-SHA256(API_KEY_PEPPER, raw_key).
- The full key contains 256 bits of CSPRNG entropy (``secrets.token_urlsafe(32)``)
  and is NEVER persisted or logged.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

from django.conf import settings

KEY_HEADER_NAME = "X-API-Key"
_KEY_PATTERN = re.compile(r"^(agw_[0-9a-f]{12})_([A-Za-z0-9_-]{32,128})$")


@dataclass(frozen=True)
class GeneratedApiKey:
    plaintext_key: str
    key_prefix: str
    key_hash: str


def hash_api_key(raw_key: str) -> str:
    """Compute HMAC-SHA256 digest of a raw API key using the configured pepper."""
    pepper = settings.API_KEY_PEPPER.encode("utf-8")
    return hmac.new(pepper, raw_key.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_api_key() -> GeneratedApiKey:
    """Generate a high-entropy API key along with its lookup prefix and hash."""
    lookup_id = secrets.token_hex(6)  # 12 hex chars (48 bits lookup namespace)
    secret_part = secrets.token_urlsafe(32)  # 256 bits of CSPRNG entropy
    key_prefix = f"agw_{lookup_id}"
    plaintext_key = f"{key_prefix}_{secret_part}"
    return GeneratedApiKey(
        plaintext_key=plaintext_key,
        key_prefix=key_prefix,
        key_hash=hash_api_key(plaintext_key),
    )


def parse_key_prefix(raw_key: str) -> str | None:
    """Extract lookup prefix if ``raw_key`` matches expected format, else ``None``."""
    if not raw_key or len(raw_key) > 200:
        return None
    match = _KEY_PATTERN.match(raw_key.strip())
    if not match:
        return None
    return match.group(1)


def verify_api_key(raw_key: str, expected_hash: str) -> bool:
    """Constant-time verification of a raw API key against its stored HMAC hash."""
    if not raw_key or not expected_hash:
        return False
    candidate_hash = hash_api_key(raw_key.strip())
    return hmac.compare_digest(candidate_hash, expected_hash)
