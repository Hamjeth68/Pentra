"""Verify Clerk session tokens (JWTs) sent by the dashboard.

Follows Clerk's manual-verification guidance: RS256 signature against the
instance JWKS, ``iss`` equal to the configured Frontend API URL, ``exp`` /
``nbf`` with a small leeway, ``azp`` in the allowed origins, and pending
sessions (``sts == "pending"``) treated as signed out.

Configuration (environment):
  CLERK_ISSUER              required to enable Clerk auth, e.g.
                            https://clerk.example.com or
                            https://your-app.clerk.accounts.dev
  CLERK_JWKS_URL            optional; defaults to <issuer>/.well-known/jwks.json
  CLERK_AUTHORIZED_PARTIES  required; comma-separated origins allowed in
                            ``azp``, e.g. https://app.example.com. Tokens
                            without a matching ``azp`` are refused, and all
                            session tokens are refused while it is unset.

The issuer and JWKS URL are operator configuration, never request input.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

import jwt

_LEEWAY_SECONDS = 5


class ClerkAuthError(Exception):
    """Token rejected. The message is safe to return to the caller."""


def is_configured() -> bool:
    return bool(os.environ.get("CLERK_ISSUER", "").strip())


def _issuer() -> str:
    return os.environ["CLERK_ISSUER"].strip().rstrip("/")


def _authorized_parties() -> list[str]:
    raw = os.environ.get("CLERK_AUTHORIZED_PARTIES", "")
    return [p.strip().rstrip("/") for p in raw.split(",") if p.strip()]


@lru_cache(maxsize=4)
def _jwks_client(url: str) -> jwt.PyJWKClient:
    # PyJWKClient caches keys and refetches on an unknown ``kid`` (key rotation).
    return jwt.PyJWKClient(url, cache_keys=True, lifespan=3600, timeout=5)


def _signing_key(token: str) -> Any:
    url = os.environ.get("CLERK_JWKS_URL", "").strip() or f"{_issuer()}/.well-known/jwks.json"
    try:
        return _jwks_client(url).get_signing_key_from_jwt(token).key
    except jwt.PyJWKClientError as exc:
        raise ClerkAuthError("Could not validate session token signing key.") from exc


def looks_like_jwt(token: str) -> bool:
    return token.count(".") == 2 and not token.startswith("pk_")


def verify_session_token(token: str) -> dict[str, Any]:
    """Return the verified claims or raise ClerkAuthError."""
    if not is_configured() or not _authorized_parties():
        # Fail closed: without an origin allowlist a token minted for any app
        # on the same Clerk instance would be accepted.
        raise ClerkAuthError("Session-token auth is not configured on this server.")
    try:
        claims = jwt.decode(
            token,
            key=_signing_key(token),
            algorithms=["RS256"],
            issuer=_issuer(),
            leeway=_LEEWAY_SECONDS,
            options={"require": ["exp", "iat", "iss", "sub"], "verify_aud": False},
        )
    except ClerkAuthError:
        raise
    except jwt.ExpiredSignatureError as exc:
        raise ClerkAuthError("Session token expired.") from exc
    except jwt.PyJWTError as exc:
        raise ClerkAuthError("Invalid session token.") from exc

    if str(claims.get("azp", "")).rstrip("/") not in _authorized_parties():
        raise ClerkAuthError("Session token was issued for a different origin.")
    if claims.get("sts") == "pending":
        raise ClerkAuthError("Session is pending; finish sign-in first.")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise ClerkAuthError("Invalid session token.")
    return claims
