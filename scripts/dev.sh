#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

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
