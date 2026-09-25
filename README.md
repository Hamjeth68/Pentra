# Pentest SaaS starter (Strix engine)

A control plane + worker scaffold that drives the Apache-2.0 Strix engine as a
library. Companion to `saas-wrapper-architecture.md`. This is Phase 0 + a Phase 1
vertical slice — runnable structure with clearly marked TODOs, not a finished
product.

## Layout

```
engine/adapter.py         # THE ONLY module that imports strix. run_scan() seam.
scripts/spike.py          # Phase 0: drive one real scan end-to-end (de-risk).
control_plane/            # FastAPI API — owns tenancy/runs/findings/usage. No strix.
  models.py               #   SQLAlchemy data model (orgs..secrets)
  db.py schemas.py queue.py
  main.py routes/runs.py
worker/                   # Data plane — runs the engine inside isolation.
  backend.py              #   §3 tenant-isolated sandbox backend (stub of the contract)
  tasks.py                #   RQ job: status → BYOK inject → run_scan → persist
requirements.txt .env.example docker-compose.yml
```

## The one seam that matters

`engine/adapter.py` wraps `strix.core.runner.run_strix_scan` — verified signature,
real `scan_config` shape, default image `ghcr.io/usestrix/strix-sandbox:1.3.0`.
Nothing else imports strix, so upstream refactors break exactly one file. Keep it
thin and pin the Strix version.

## Run the Phase 0 spike (do this first)

```bash
python -m venv .venv && source .venv/bin/activate
pip install strix-agent==1.3.0            # + Docker running
export STRIX_LLM=openrouter/z-ai/glm-5.3
export LLM_API_KEY=sk-...
python scripts/spike.py ./a-repo-you-own  # ONLY a target you own/authorized
```

If findings/usage come back, the engine seam works. Then wire
`collect_findings` / `collect_usage` in the adapter to the run's SARIF +
report state (`strix/report/`).

## Run the control plane (Phase 1)

```bash
pip install -r requirements.txt
docker compose up -d db redis
uvicorn control_plane.main:app --reload
# in another shell, on a Docker host with strix-agent installed:
rq worker scans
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
| Findings/usage from SARIF | `engine/adapter.py` | stub — wire to `strix/report/` |
| Run launch params (targets/model/budget) | add a params JSON column on `Run` | TODO |
| Quota enforcement | `control_plane/queue.py` | stub |
| Billing / Stripe | — | Phase 4 |

## Licensing (keep this)

Apache-2.0. Keep Strix's `LICENSE`/`NOTICE` in the worker image that ships the
engine; don't use the "Strix" name/logo; note significant changes if you modify
engine source. Do not wire into `strix/interface/cloud/*` (their commercial
backend) — this control plane replaces it.
```
