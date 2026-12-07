"""Target asset endpoints — register, list, verify, delete."""

from __future__ import annotations

import os
import secrets as _secrets
import time
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import require_role
from ..db import get_db
from ..models import AssetType, Org, Role, Run, Target
from ..ownership import WELL_KNOWN_PATH as _WELL_KNOWN_PATH
from ..ownership import OwnershipCheckError, verify_http_ownership
from .runs import current_org

router = APIRouter(prefix="/v1", tags=["targets"])


class TargetCreate(BaseModel):
    value: str = Field(..., description="URL, IP range, repo path, or AD domain")
    kind: str = Field(default="domain")
    asset_type: str | None = None


def _ownership_bypassed() -> bool:
    """Dev-only bypass for the ownership challenge (local scans/tests)."""
    flags = (
        os.environ.get("AUTO_VERIFY_TARGETS", ""),
        os.environ.get("PENTRA_DEV_AUTH", ""),
    )
    return any(f.lower() in ("1", "true", "yes") for f in flags)


# Asset types the HTTP challenge can prove. Repos, networks, AD domains and
# the rest need a different challenge (DNS TXT, signed authorization, or a
# customer-hosted gateway) that does not exist yet.
_HTTP_VERIFIABLE = {AssetType.web_app.value, AssetType.api.value}

# Each ownership check makes outbound requests to a host the user chose, so
# limit how often one target can be checked (per API process).
VERIFY_COOLDOWN_SECONDS = 10.0
_last_verify_attempt: dict[str, float] = {}


def _check_verify_rate(target_id: str) -> None:
    now = time.monotonic()
    last = _last_verify_attempt.get(target_id)
    if last is not None and now - last < VERIFY_COOLDOWN_SECONDS:
        raise HTTPException(
            429, f"Ownership was just checked; try again in {VERIFY_COOLDOWN_SECONDS:.0f} seconds."
        )
    _last_verify_attempt[target_id] = now


def _verify_http_ownership(value: str, token: str) -> bool:
    """Prove control of a web target via the well-known-path token.

    Implemented in control_plane.ownership with SSRF controls (public IPs
    only, pinned connection, no redirects). Kept as a module-level seam so
    tests can stub it.
    """
    return verify_http_ownership(value, token)


def _target_out(target: Target, db: Session) -> dict:
    try:
        run_count = (
            db.query(Run)
            .filter(Run.org_id == target.org_id)
            .filter(Run.params["targets"].as_json().contains([target.value]))
            .count()
        )
    except Exception:
        run_count = 0
    return {
        "id": target.id,
        "org_id": target.org_id,
        "kind": target.kind,
        "asset_type": target.asset_type,
        "value": target.value,
        "scope_json": {k: v for k, v in (target.scope_json or {}).items() if k != "verification_token"},
        "verified": target.verified_at is not None,
        "verified_at": target.verified_at,
        "verification_token": (target.scope_json or {}).get("verification_token"),
        "verification_instructions": (
            None
            if target.verified_at is not None
            else f"Serve the token at {_WELL_KNOWN_PATH} on this host, then POST /v1/targets/{target.id}/verify"
        ),
        "created_at": target.created_at,
        "run_count": run_count,
    }


@router.post("/targets", status_code=201)
def create_target(
    body: TargetCreate,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> dict:
    existing = db.query(Target).filter(
        Target.org_id == org.id,
        Target.value == body.value,
    ).first()
    if existing is not None:
        raise HTTPException(409, "target with this value is already registered")

    asset_type = body.asset_type
    if asset_type is None:
        v = body.value.lower()
        if v.startswith("https://") or v.startswith("http://"):
            asset_type = AssetType.web_app.value
        elif v.startswith("/") or v.endswith(".git"):
            asset_type = AssetType.repo.value
        elif "/" in v and any(c.isdigit() for c in v.split("/")[0]):
            asset_type = AssetType.network.value
        else:
            asset_type = AssetType.web_app.value

    # Secure by default: a new target is UNVERIFIED and carries an ownership
    # token the operator must publish before it can be scanned. The dev bypass
    # (AUTO_VERIFY_TARGETS / PENTRA_DEV_AUTH) auto-verifies for local work only.
    bypass = _ownership_bypassed()
    target = Target(
        org_id=org.id,
        kind=body.kind,
        asset_type=asset_type,
        value=body.value,
        scope_json={"allowlist": [body.value], "verification_token": f"pentra-verify-{_secrets.token_urlsafe(24)}"},
        verified_at=datetime.now(timezone.utc) if bypass else None,
    )
    db.add(target)
    db.commit()
    db.refresh(target)
    audit("target.create", org, request, target_id=target.id, value=target.value,
          auto_verified=bypass)
    return _target_out(target, db)


@router.get("/targets")
def list_targets(
    db: Session = Depends(get_db),
    org: Org = Depends(current_org),
) -> list[dict]:
    targets = (
        db.query(Target)
        .filter(Target.org_id == org.id)
        .order_by(Target.created_at.desc())
        .all()
    )
    return [_target_out(t, db) for t in targets]


@router.get("/targets/{target_id}")
def get_target(
    target_id: str,
    db: Session = Depends(get_db),
    org: Org = Depends(current_org),
) -> dict:
    target = db.query(Target).filter(
        Target.id == target_id, Target.org_id == org.id
    ).first()
    if target is None:
        raise HTTPException(404, "target not found")
    return _target_out(target, db)


@router.post("/targets/{target_id}/verify")
def verify_target(
    target_id: str,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> dict:
    target = db.query(Target).filter(
        Target.id == target_id, Target.org_id == org.id
    ).first()
    if target is None:
        raise HTTPException(404, "target not found")

    token = (target.scope_json or {}).get("verification_token", "")
    if not _ownership_bypassed():
        asset_type = target.asset_type.value if hasattr(target.asset_type, "value") else target.asset_type
        if asset_type not in _HTTP_VERIFIABLE:
            raise HTTPException(
                422,
                f"Automated ownership verification is not available for "
                f"'{asset_type}' targets yet. Only web and API targets can be verified.",
            )
        _check_verify_rate(target.id)
        try:
            proven = bool(token) and _verify_http_ownership(target.value, token)
        except OwnershipCheckError as exc:
            raise HTTPException(422, str(exc)) from exc
        if not proven:
            raise HTTPException(
                422,
                f"Ownership not proven. Serve the token at {_WELL_KNOWN_PATH} on "
                f"{target.value} (it must contain '{token}'), then retry. This proves "
                "you control the target before any scan is permitted.",
            )
    target.verified_at = datetime.now(timezone.utc)
    db.commit()
    audit("target.verify", org, request, target_id=target.id, value=target.value,
          bypassed=_ownership_bypassed())
    db.refresh(target)
    return _target_out(target, db)


@router.delete("/targets/{target_id}", status_code=204)
def delete_target(
    target_id: str,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> None:
    target = db.query(Target).filter(
        Target.id == target_id, Target.org_id == org.id
    ).first()
    if target is None:
        raise HTTPException(404, "target not found")
    db.delete(target)
    db.commit()
    audit("target.delete", org, request, target_id=target_id, value=target.value)
