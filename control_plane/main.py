"""FastAPI control plane — the SaaS API.

This process NEVER runs untrusted agent code and never imports pentra. It owns
tenancy, runs, findings, usage, billing. Workers do the dangerous part.
"""

from __future__ import annotations

import os

from fastapi import FastAPI

from .db import init_db
from .routes import runs, llm

PRODUCT_NAME = os.environ.get("PRODUCT_NAME", "Pentest Platform")

app = FastAPI(title=f"{PRODUCT_NAME} API", version="0.1.0")
app.include_router(runs.router)
app.include_router(llm.router)


@app.on_event("startup")
def _startup() -> None:
    # Dev convenience only. Use Alembic migrations in production.
    init_db()


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "product": PRODUCT_NAME}


@app.get("/")
def root() -> dict[str, str]:
    return {"name": PRODUCT_NAME, "docs": "/docs", "health": "/healthz"}
