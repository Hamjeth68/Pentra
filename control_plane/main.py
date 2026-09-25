"""FastAPI control plane — the SaaS API.

This process NEVER runs untrusted agent code and never imports strix. It owns
tenancy, runs, findings, usage, billing. Workers do the dangerous part.
"""

from __future__ import annotations

from fastapi import FastAPI

from .db import init_db
from .routes import runs

app = FastAPI(title="Pentest SaaS Control Plane", version="0.1.0")
app.include_router(runs.router)


@app.on_event("startup")
def _startup() -> None:
    # Dev convenience only. Use Alembic migrations in production.
    init_db()


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}
