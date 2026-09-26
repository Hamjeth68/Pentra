# Pentest SaaS starter (Pentra engine)

A locally runnable control plane + worker that drives the vendored Apache-2.0
Pentra engine through one adapter. It is a product foundation, not yet a secure
multi-tenant SaaS.

## Local setup

Requirements: Python 3.12, `uv`, and a running Docker daemon (Docker Desktop or
Colima). Then:

```bash
make setup
# Edit .env: choose STRIX_LLM and add its LLM_API_KEY.
make dev
```

Open `http://localhost:8000/docs`. `make dev` runs Postgres and Redis in
Compose, then runs the API and RQ worker on the host. Host execution is
intentional: it lets Pentra safely mount an authorized local repository into its
sandbox container without Docker-in-Docker path mismatches.

Create a quick, budget-capped scan:

```bash
curl -X POST http://localhost:8000/v1/runs \
  -H 'content-type: application/json' \
  -d '{"targets":["/absolute/path/to/repo-you-own"],"scan_mode":"quick","max_budget_usd":2}'
```

Use only targets you own or are explicitly authorized to test. Run `make test`
for local regressions and `make stop` to stop Postgres and Redis.

## Make it your product

Set `PRODUCT_NAME` in `.env` for the API/OpenAPI identity. Keep product code in
`control_plane/`, `worker/`, and your future frontend; keep upstream-specific
code behind `engine/adapter.py`. Before distribution, replace Pentra names and
artwork in user-facing surfaces, while retaining the Apache-2.0 license and
required notices and documenting significant engine changes.

## Layout

```
engine/adapter.py         # THE ONLY module that imports pentra. run_scan() seam.
scripts/spike.py          # Phase 0: drive one real scan end-to-end (de-risk).
control_plane/            # FastAPI API — owns tenancy/runs/findings/usage. No pentra.
  models.py               #   SQLAlchemy data model (orgs..secrets)
  db.py schemas.py queue.py
  main.py routes/runs.py
worker/                   # Data plane — runs the engine inside isolation.
  backend.py              #   §3 tenant-isolated sandbox backend (stub of the contract)
  tasks.py                #   RQ job: status → BYOK inject → run_scan → persist
requirements.txt .env.example docker-compose.yml
```

## The one seam that matters

`engine/adapter.py` wraps `strix.core.runner.run_strix_scan` using the vendored
Pentra 1.6.2 source and its default sandbox image.
Nothing else imports pentra, so upstream refactors break exactly one file. Keep it
thin and pin the Pentra version.

## Run the engine-only spike

```bash
. .venv/bin/activate
export STRIX_LLM=openrouter/z-ai/glm-5.3
export LLM_API_KEY=sk-...
python scripts/spike.py ./a-repo-you-own  # ONLY a target you own/authorized
```

The adapter reads findings and usage from the engine's persisted run artifacts.

## Run components manually

```bash
docker compose up -d db redis
.venv/bin/uvicorn control_plane.main:app --reload
# in another shell:
.venv/bin/rq worker scans --url redis://localhost:56379/0
```

```bash
curl -XPOST localhost:8000/v1/runs -H 'content-type: application/json' \
  -d '{"targets":["./repo-you-own"],"scan_mode":"deep","max_budget_usd":2}'
curl localhost:8000/v1/runs
```

## What is deliberately stubbed (and where)

| Area | File | Status |
|------|------|--------|
| AuthN/Z, orgs, RBAC | `routes/runs.py` (`current_org`) | dev stub — single org |
| Target ownership + egress scope | `routes/runs.py`, `worker/backend.py` | **must build before multi-tenant** |
| Tenant isolation backend | `worker/backend.py` | contract only — Phase 2, the real work |
| BYOK secret decrypt/inject | `worker/tasks.py` (`_inject_byok_creds`) | stub |
| Findings/usage persistence | `engine/adapter.py`, `worker/tasks.py` | local vertical slice |
| Quota enforcement | `control_plane/queue.py` | stub |
| Billing / Stripe | — | Phase 4 |

## Licensing (keep this)

Apache-2.0. Keep Pentra's `LICENSE`/`NOTICE` in the worker image that ships the
engine; don't use the "Pentra" name/logo; note significant changes if you modify
engine source. Do not wire into `strix/interface/cloud/*` (their commercial
backend) — this control plane replaces it.
