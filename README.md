# Pentest SaaS starter (Pentra engine)

A locally runnable control plane + worker that drives the Apache-2.0 Strix
engine (`strix-agent==1.6.2`, installed from PyPI) through one adapter. It is a product foundation, not yet a secure
multi-tenant SaaS.

## Local setup

This is a monorepo: two Next.js apps in a pnpm workspace (`apps/*`) plus the
Python control plane and worker at the root.

| Service | Path | URL |
| --- | --- | --- |
| API (FastAPI) | `control_plane/` | http://localhost:8000/docs |
| Worker (RQ) | `worker/` | (queue `scans`) |
| Dashboard | `apps/web` (`@pentra/web`, deployed to Vercel) | http://localhost:3000 |
| Dashboard (Tailwind) | `apps/pentra` (`@pentra/pentra`) | http://localhost:3002 (`PENTRA_PORT`) |
| Postgres / Redis | `docker-compose.yml` | :55432 / :56379 |

Requirements: Node 20+, pnpm 11+, Python 3.12, `uv`, and a running Docker
daemon (Docker Desktop or Colima). Then:

```bash
pnpm setup        # pnpm install + Python venv + .env
# Edit .env: choose STRIX_LLM and add its LLM_API_KEY.
pnpm dev          # Postgres + Redis, then API, worker and both web apps
```

Common commands (run from the repo root):

| Command | What it does |
| --- | --- |
| `pnpm dev` | Everything: infra, API, worker, both web apps (Ctrl-C stops all) |
| `pnpm dev:services` | Infra + API + worker only |
| `pnpm dev:apps` | Both web apps only |
| `pnpm dev:api` / `dev:worker` / `dev:web` / `dev:pentra` | One service |
| `pnpm build` | Production build of both web apps |
| `pnpm typecheck` | `tsc --noEmit` in both web apps |
| `pnpm lint` | Lint both web apps |
| `pnpm test` | Python test suite |
| `pnpm check` | typecheck + test + build |
| `pnpm infra` / `pnpm stop` | Start / stop Postgres and Redis |

The Makefile targets (`make setup`, `make dev`, `make dev-all`, `make test`,
`make web`, `make pentra`, `make stop`) still work. `make dev` runs only infra,
API and worker.

The API and worker run on the host, not in Compose. Host execution is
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
`control_plane/`, `worker/`, and `apps/`; keep upstream-specific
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
apps/web/                 # Next.js dashboard (@pentra/web), deployed to Vercel
apps/pentra/              # Next.js + Tailwind dashboard (@pentra/pentra)
ai-gateway-example/       # Standalone AI SDK example (workspace package)
scripts/run.sh            # Runs the API or worker with .env loaded
package.json pnpm-workspace.yaml pnpm-lock.yaml   # JS workspace root
requirements.txt .env.example docker-compose.yml
```

## The one seam that matters

`engine/adapter.py` wraps `strix.core.runner.run_strix_scan` from the
`strix-agent==1.6.2` PyPI package (pinned in `requirements.txt`) and its default
sandbox image. The renamed local fork (`strix-main`, package `pentra` 1.0.0) is
not used by the SaaS; switching to it is an open decision.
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
