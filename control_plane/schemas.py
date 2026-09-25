"""Pydantic request/response schemas for the public API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class RunCreate(BaseModel):
    targets: list[str] = Field(..., min_length=1)
    instruction: str = ""
    scan_mode: str = "deep"
    model: str | None = None                 # BYOK model id
    max_budget_usd: float | None = Field(default=5.0, ge=0)   # enforce a default cap
    max_turns: int | None = Field(default=None, ge=1, le=1000)

    @field_validator("scan_mode")
    @classmethod
    def validate_scan_mode(cls, value: str) -> str:
        if value not in {"quick", "standard", "deep"}:
            raise ValueError("scan_mode must be quick, standard, or deep")
        return value


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    status: str
    scan_mode: str
    instruction: str
    tokens_in: int
    tokens_out: int
    cost_cents: int
    created_at: datetime
    started_at: datetime | None
    ended_at: datetime | None

    error: str | None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    severity: str
    cwe: str | None
    owasp: str | None
    title: str
    status: str
