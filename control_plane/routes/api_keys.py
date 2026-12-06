"""Platform API keys — let CI/CD and scripts call the control plane.

Routes:
  GET    /v1/api-keys        – list this org's keys (metadata only, never the key)
  POST   /v1/api-keys        – mint a key; the plaintext is returned ONCE
  DELETE /v1/api-keys/{id}   – revoke a key immediately

Only the SHA-256 hash is stored (see control_plane.auth). Name, role and a
short display prefix live in ApiKey.scopes so no schema migration is needed.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import _ROLE_ORDER, generate_api_key, require_role
from ..db import get_db
from ..models import ApiKey, Org, Role

router = APIRouter(prefix="/v1/api-keys", tags=["api-keys"])


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    role: Role = Role.member


class ApiKeyOut(BaseModel):
    id: str
    name: str
    role: str
    prefix: str                 # e.g. "pk_AbC1…" — enough to recognise, useless to attack
    created_at: datetime | None
    last_used_at: datetime | None


class ApiKeyCreated(ApiKeyOut):
    key: str                    # plaintext, shown once


def _out(record: ApiKey) -> dict[str, Any]:
    scopes = record.scopes or {}
    return {
        "id": record.id,
        "name": scopes.get("name") or "Unnamed key",
        "role": scopes.get("role", Role.member.value),
        "prefix": scopes.get("prefix") or "pk_…",
        "created_at": record.created_at,
        "last_used_at": record.last_used_at,
    }


@router.get("", response_model=list[ApiKeyOut])
def list_keys(db: Session = Depends(get_db), org: Org = Depends(require_role(Role.admin))) -> list[dict[str, Any]]:
    keys = db.query(ApiKey).filter(ApiKey.org_id == org.id).order_by(ApiKey.created_at.desc()).all()
    return [_out(k) for k in keys]


@router.post("", response_model=ApiKeyCreated, status_code=201)
def create_key(
    body: ApiKeyCreate,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.admin)),
) -> dict[str, Any]:
    caller_role = getattr(request.state, "principal_role", None) or Role.viewer
    if _ROLE_ORDER[body.role] > _ROLE_ORDER.get(caller_role, 0):
        raise HTTPException(403, f"You cannot create a key with role '{body.role.value}' — higher than your own.")

    plaintext, key_hash = generate_api_key()
    record = ApiKey(
        org_id=org.id,
        hash=key_hash,
        scopes={"role": body.role.value, "name": body.name.strip(), "prefix": plaintext[:8] + "…"},
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    audit("api_key.create", org, request, key_id=record.id, key_role=body.role.value)
    return {**_out(record), "key": plaintext}


@router.delete("/{key_id}", status_code=204)
def revoke_key(
    key_id: str,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.admin)),
) -> None:
    record = db.query(ApiKey).filter(ApiKey.id == key_id, ApiKey.org_id == org.id).first()
    if record is None:
        raise HTTPException(404, "API key not found")
    if getattr(request.state, "api_key_id", None) == record.id:
        raise HTTPException(409, "You can't revoke the key you're using for this request.")
    db.delete(record)
    db.commit()
    audit("api_key.revoke", org, request, key_id=key_id)
