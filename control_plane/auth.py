"""Authentication & authorization for the control plane.

Replaces the single-dev-org stub. A caller presents an API key as either
``Authorization: Bearer <key>`` or ``X-API-Key: <key>``. Keys look like
``pk_<43 url-safe chars>``; we store ONLY their SHA-256 hash (see ApiKey.hash),
so a database leak never exposes a usable key. A request resolves:

    key -> sha256 -> ApiKey row -> Org   (tenancy)
    ApiKey.scopes["role"] -> Role        (authorization / RBAC)

Writes (launch/cancel/verify runs, save LLM keys, register/delete targets) are
gated to editor roles; reads are allowed for any valid key. The role is carried
on the key so machine clients work without a user session.

DASHBOARD USERS
  The Next.js dashboard forwards the user's Clerk session token as the bearer.
  It is verified in control_plane.clerk_auth (JWKS signature, issuer, expiry,
  authorized party) and mapped to an org + role through the ``memberships``
  table. Enable it by setting CLERK_ISSUER. Add members with
  ``python -m scripts.bootstrap ... --clerk-user-id user_...``.

LOCAL DEV ESCAPE HATCH
  Set ``PENTRA_DEV_AUTH=1`` to bypass key checks and resolve to a single
  bootstrap org, so ``make dev`` and the /docs page stay frictionless. It
  defaults OFF — a deployment with the var unset enforces real auth. When
  bypassed the principal is treated as an owner, so RBAC does not block local
  calls.

Bootstrap the first org + key with ``python -m scripts.bootstrap`` (or
``make bootstrap``).
"""

from __future__ import annotations

import hashlib
import os
import secrets as _secrets
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from . import clerk_auth
from .db import get_db
from .models import ApiKey, Membership, Org, Role

_KEY_PREFIX = "pk_"
_ROLE_ORDER = {Role.viewer: 0, Role.member: 1, Role.admin: 2, Role.owner: 3}


# ── Key helpers ────────────────────────────────────────────────────────────────

def generate_api_key() -> tuple[str, str]:
    """Return (plaintext_key, sha256_hash). Show the plaintext to the user ONCE."""
    plaintext = _KEY_PREFIX + _secrets.token_urlsafe(32)
    return plaintext, hash_key(plaintext)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _dev_auth_enabled() -> bool:
    return os.environ.get("PENTRA_DEV_AUTH", "").lower() in ("1", "true", "yes")


def _extract_key(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    api_key = request.headers.get("x-api-key")
    return api_key.strip() if api_key else None


def _dev_org(db: Session) -> Org:
    """Get-or-create the local bootstrap org (dev-auth mode only)."""
    org = db.query(Org).first()
    if org is None:
        org = Org(name="dev-org")
        db.add(org)
        db.commit()
        db.refresh(org)
    return org


# ── Dependencies ─────────────────────────────────────────────────────────────

def authenticate(request: Request, db: Session = Depends(get_db)) -> Org:
    """Resolve the calling org from the API key. 401 if missing/invalid.

    Stashes the caller's role on ``request.state.principal_role`` so RBAC can
    read it without a second DB lookup.
    """
    if _dev_auth_enabled():
        request.state.principal_role = Role.owner
        return _dev_org(db)

    key = _extract_key(request)
    if not key:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Missing credentials. Send 'Authorization: Bearer <key or session token>' or 'X-API-Key'.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if clerk_auth.looks_like_jwt(key):
        return _authenticate_session(request, db, key)

    record = db.query(ApiKey).filter(ApiKey.hash == hash_key(key)).first()
    if record is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid API key.")

    org = db.get(Org, record.org_id)
    if org is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "API key is not bound to an org.")

    record.last_used_at = datetime.now(timezone.utc)
    db.commit()
    request.state.api_key_id = record.id

    role_str = (record.scopes or {}).get("role", Role.member.value)
    try:
        request.state.principal_role = Role(role_str)
    except ValueError:
        # An unrecognised role on a key grants the least, not a default.
        request.state.principal_role = Role.viewer
    return org


def _authenticate_session(request: Request, db: Session, token: str) -> Org:
    """Resolve a dashboard user (Clerk session token) to an org and role.

    The token proves identity only. Org access and role come from the
    ``memberships`` table. ``X-Pentra-Org`` may pick one of the caller's own
    orgs; it is checked against their memberships and grants nothing by itself.
    """
    try:
        claims = clerk_auth.verify_session_token(token)
    except clerk_auth.ClerkAuthError as exc:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, str(exc), headers={"WWW-Authenticate": "Bearer"}
        ) from exc

    subject = claims["sub"]
    memberships = db.query(Membership).filter(Membership.subject == subject).all()
    if not memberships:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Your account is not a member of any organization.")

    requested_org = (request.headers.get("x-pentra-org") or "").strip()
    if requested_org:
        membership = next((m for m in memberships if m.org_id == requested_org), None)
        if membership is None:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "You are not a member of that organization.")
    elif len(memberships) == 1:
        membership = memberships[0]
    else:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "You belong to several organizations; send 'X-Pentra-Org: <org id>'.",
        )

    org = db.get(Org, membership.org_id)
    if org is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Organization no longer exists.")
    request.state.principal_role = membership.role
    request.state.principal_subject = subject
    return org


def require_role(minimum: Role):
    """Dependency factory: require the caller's role to be >= ``minimum``.

    Depends on ``authenticate`` so it shares the same resolution (and the same
    test override), then compares the role stashed on request.state. A caller
    with no resolved role is treated as a viewer. In dev-auth mode the caller
    is an owner, so nothing is blocked locally.
    """

    def _dep(request: Request, org: Org = Depends(authenticate)) -> Org:
        # Fail closed: a principal without a resolved role gets the lowest.
        role = getattr(request.state, "principal_role", None) or Role.viewer
        if _ROLE_ORDER.get(role, 0) < _ROLE_ORDER[minimum]:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                f"This action requires role '{minimum.value}' or higher; "
                f"you have '{role.value}'.",
            )
        return org

    return _dep
