"""Pydantic request/response schemas for the public API."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class RunCreate(BaseModel):
    targets: list[str] = Field(..., min_length=1)
    instruction: str = ""
    scan_mode: str = "deep"
    model: str | None = None                 # BYOK model id
    max_budget_usd: float | None = Field(default=5.0, ge=0)   # enforce a default cap


class RunOut(BaseModel):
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

    class Config:
        from_attributes = True


class FindingOut(BaseModel):
    id: str
    severity: str
    cwe: str | None
    owasp: str | None
    title: str
    status: str

    class Config:
        from_attributes = True
