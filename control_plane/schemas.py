"""Pydantic request/response schemas for the public API."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator

# Valid engagement types — mirrors models.EngagementType
_ENGAGEMENT_TYPES = {
    "standard",
    "continuous",
    "ad_password_audit",
    "phishing_impact",
    "network_seg",
    "insider_threat",
}


class RunCreate(BaseModel):
    targets: list[str] = Field(..., min_length=1)
    instruction: str = Field(default="", max_length=4000)
    scan_mode: str = "deep"
    engagement_type: str = "standard"
    model: str | None = None                 # BYOK model id
    max_budget_usd: float | None = Field(default=5.0, ge=0)   # enforce a default cap
    max_turns: int | None = Field(default=None, ge=1, le=1000)

    @field_validator("scan_mode")
    @classmethod
    def validate_scan_mode(cls, value: str) -> str:
        if value not in {"quick", "standard", "deep"}:
            raise ValueError("scan_mode must be quick, standard, or deep")
        return value

    @field_validator("engagement_type")
    @classmethod
    def validate_engagement_type(cls, value: str) -> str:
        if value not in _ENGAGEMENT_TYPES:
            raise ValueError(
                f"engagement_type must be one of: {', '.join(sorted(_ENGAGEMENT_TYPES))}"
            )
        return value


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    status: str
    scan_mode: str
    engagement_type: str
    instruction: str
    params: dict
    tokens_in: int
    tokens_out: int
    cost_cents: int
    created_at: datetime
    started_at: datetime | None
    ended_at: datetime | None
    error: str | None
    verify_of_run_id: str | None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    run_id: str
    severity: str
    status: str
    cwe: str | None
    owasp: str | None
    cvss_score: float | None
    title: str
    poc_ref: str | None
    dedupe_key: str | None
    # Attack path chain: ordered list of steps the agent took to reach this finding.
    # Each step: {"step": int, "host": str, "action": str, "result": str}
    attack_path_json: list[Any] | None
    # Blast radius from this foothold: reachable hosts, credentials, data stores.
    blast_radius_json: dict[str, Any] | None
    # 1-click fix hint: {"type": str, "description": str, "references": [...]}
    fix_action: dict[str, Any] | None
    fix_verified_at: datetime | None
    created_at: datetime


class FindingPatch(BaseModel):
    """Used to triage or mark a finding fixed."""
    status: str | None = None
    fix_action: dict[str, Any] | None = None

    @field_validator("status")
    @classmethod
    def validate_status(cls, value: str | None) -> str | None:
        if value is not None and value not in {
            "open", "triaged", "accepted", "fixed", "verified", "regressed"
        }:
            raise ValueError(
                "status must be: open, triaged, accepted, fixed, verified, or regressed"
            )
        return value

    @field_validator("fix_action")
    @classmethod
    def validate_fix_references(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        """References are rendered as links in the dashboard: http(s) URLs only."""
        if value is None or value.get("references") is None:
            return value
        refs = value["references"]
        if not isinstance(refs, list):
            raise ValueError("fix_action.references must be a list of http(s) URLs")
        for ref in refs:
            parts = urlsplit(ref) if isinstance(ref, str) else None
            if parts is None or parts.scheme not in ("http", "https") or not parts.netloc:
                raise ValueError("fix_action.references must contain only http(s) URLs")
        return value


class VerifyRunCreate(BaseModel):
    """Request body to launch a verification re-run for specific fixed findings.

    If finding_ids is empty, all findings with status='fixed' in the original
    run are re-tested.
    """
    finding_ids: list[str] = Field(default_factory=list)
    max_budget_usd: float | None = Field(default=2.0, ge=0)
    max_turns: int | None = Field(default=None, ge=1, le=500)
