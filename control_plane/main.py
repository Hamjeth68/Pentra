"""FastAPI control plane — the SaaS API.

This process NEVER runs untrusted agent code and never imports strix. It owns
tenancy, runs, findings, usage, billing. Workers do the dangerous part.
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .db import init_db
from .routes import runs, llm
from .routes.targets import router as targets_router
from .routes.findings import router as findings_router
from .routes.api_keys import router as api_keys_router
from .routes.stream import router_stream as stream_router

PRODUCT_NAME = os.environ.get("PRODUCT_NAME", "Pentest Platform")
logger = logging.getLogger(__name__)


def _flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


_DEV_AUTH = _flag("PENTRA_DEV_AUTH")
_DEPLOYED = os.environ.get("PENTRA_ENV", "").strip().lower() in ("production", "staging")

# Refuse to run a deployed environment with the dev escape hatches on.
if _DEPLOYED:
    if _DEV_AUTH:
        raise RuntimeError("PENTRA_DEV_AUTH must not be set when PENTRA_ENV is production or staging.")
    if not os.environ.get("SECRET_ENC_KEY", "").strip():
        raise RuntimeError("SECRET_ENC_KEY is required when PENTRA_ENV is production or staging.")
    from .crypto import _load_key

    _load_key()  # raises if the key isn't a valid 32-byte AES key
if _DEV_AUTH:
    logger.warning(
        "PENTRA_DEV_AUTH is ON: authentication, target ownership and scope checks are "
        "bypassed. Never expose this API beyond localhost."
    )

# Interactive docs and the OpenAPI schema map the whole API: serve them only
# in local dev, or when explicitly requested.
_SHOW_DOCS = _DEV_AUTH or _flag("PENTRA_EXPOSE_DOCS")

app = FastAPI(
    title=f"{PRODUCT_NAME} API",
    version="0.1.0",
    docs_url="/docs" if _SHOW_DOCS else None,
    redoc_url="/redoc" if _SHOW_DOCS else None,
    openapi_url="/openapi.json" if _SHOW_DOCS else None,
)

# CORS — set ALLOWED_ORIGINS to a comma-separated allowlist in production.
# Defaults to localhost dev origins (never "*"): a wildcard origin combined with
# credentialed requests is rejected by browsers and unsafe, so we only enable
# credentials for an explicit allowlist.
_origins_env = os.environ.get("ALLOWED_ORIGINS", "").strip()
if _origins_env == "*":
    # Explicit opt-in to a public, credential-less API.
    _origins, _allow_credentials = ["*"], False
elif _origins_env:
    _origins, _allow_credentials = [o.strip() for o in _origins_env.split(",") if o.strip()], True
else:
    _origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
    _allow_credentials = True
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=_allow_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(runs.router, prefix="/api/backend/v1")
app.include_router(llm.router, prefix="/api/backend/v1")
app.include_router(targets_router, prefix="/api/backend/v1")
app.include_router(findings_router, prefix="/api/backend/v1")
app.include_router(api_keys_router, prefix="/api/backend/v1")
app.include_router(stream_router, prefix="/api/backend/v1")


@app.on_event("startup")
def _startup() -> None:
    # Dev convenience only. Use Alembic migrations in production.
    init_db()


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "product": PRODUCT_NAME}


@app.get("/")
def root() -> dict[str, str]:
    return {"name": PRODUCT_NAME, "docs": "/docs" if _SHOW_DOCS else "disabled", "health": "/healthz"}
