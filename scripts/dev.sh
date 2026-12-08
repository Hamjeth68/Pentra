#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

# Put the repo root on PYTHONPATH so both the API and the RQ worker can import
# the local packages (control_plane, worker, engine). uvicorn injects cwd itself
# when given an import string, but the `rq` console script does not: its
# sys.path[0] is .venv/bin, so without this the worker fails to import
# worker.tasks.run_scan_job at job-execution time (every scan would die with a
# ModuleNotFoundError the moment it is dequeued).
export PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$PWD"

if [[ ! -x .venv/bin/uvicorn || ! -x .venv/bin/rq ]]; then
  echo "Local environment is missing. Run: make setup" >&2
  exit 1
fi
if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env. Add LLM_API_KEY before launching a real scan." >&2
fi

set -a
# shellcheck disable=SC1091
source .env
set +a

# Wait for Postgres to accept a real connection before starting the API. On a
# cold `docker compose up`, the postgres image initializes its data directory
# and restarts mid-boot, so the mapped port briefly accepts TCP and then drops
# the connection ("server closed the connection unexpectedly"). Gate on an
# actual connect with the same DATABASE_URL the app uses, which also validates
# the credentials and database name rather than just an open port.
echo "Waiting for the database to accept connections..."
for i in $(seq 1 60); do
  if .venv/bin/python - <<'PY' 2>/dev/null
import os
import sys

import psycopg

url = os.environ.get(
    "DATABASE_URL", "postgresql://pentra:pentra@localhost:55432/pentra_saas"
).replace("postgresql+psycopg://", "postgresql://")
try:
    psycopg.connect(url, connect_timeout=2).close()
except Exception:
    sys.exit(1)
PY
  then
    break
  fi
  if [[ "$i" -eq 60 ]]; then
    echo "Database did not become ready in time. Is 'docker compose up -d db' running?" >&2
    exit 1
  fi
  sleep 1
done

cleanup() {
  kill "${api_pid:-}" "${worker_pid:-}" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

.venv/bin/uvicorn control_plane.main:app --reload --port 8000 &
api_pid=$!
export OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES
.venv/bin/rq worker scans --url "${REDIS_URL:-redis://localhost:56379/0}" &
worker_pid=$!

echo "${PRODUCT_NAME:-Pentest Platform} is running at http://localhost:8000/docs"
echo "Only scan systems you own or are explicitly authorized to test."
wait -n "$api_pid" "$worker_pid"
