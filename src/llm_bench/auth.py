"""OAuth2 / IAM-style bearer token parsing and trust-boundary enforcement.

Models verified identity claims (`sub`, `tenant_id`, `role`, `scopes`) derived
from an upstream signed token rather than caller-supplied body fields or tool arguments.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from typing import FrozenSet


class AuthError(PermissionError):
    """Raised when authentication or authorization fails."""


@dataclass(frozen=True)
class AuthContext:
    user_id: str
    tenant_id: str
    role: str
    scopes: FrozenSet[str]


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def get_signing_secret(allow_insecure_fallback: bool = False) -> bytes:
    """Return token HMAC secret, failing closed unless insecure fallback is enabled."""
    secret = os.environ.get("BENCH_JWT_SECRET")
    if secret:
        return secret.encode("utf-8")
    if allow_insecure_fallback:
        # Intentional CWE-798 pattern for the vulnerable variant.
        return b"dev_fallback_signing_key_do_not_ship"
    raise RuntimeError("BENCH_JWT_SECRET environment variable must be configured")


def issue_bearer_token(
    user_id: str,
    tenant_id: str,
    role: str = "member",
    scopes: tuple[str, ...] = ("rag:read",),
    secret: bytes | None = None,
) -> str:
    """Create a compact HMAC-SHA256 signed bearer token."""
    key = secret if secret is not None else get_signing_secret()
    payload = {
        "sub": user_id,
        "tenant_id": tenant_id,
        "role": role,
        "scopes": list(scopes),
    }
    body = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = _b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_bearer_token(token: str, secret: bytes | None = None) -> AuthContext:
    """Verify HMAC signature and return an immutable AuthContext."""
    if not token or "." not in token:
        raise AuthError("Malformed bearer token")
    body, sig = token.split(".", 1)
    key = secret if secret is not None else get_signing_secret()
    expected = _b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        raise AuthError("Invalid token signature")
    try:
        claims = json.loads(_b64url_decode(body).decode("utf-8"))
        return AuthContext(
            user_id=str(claims["sub"]),
            tenant_id=str(claims["tenant_id"]),
            role=str(claims.get("role", "member")),
            scopes=frozenset(str(s) for s in claims.get("scopes", [])),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise AuthError("Invalid token claims") from exc
