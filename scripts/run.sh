#!/usr/bin/env bash
# Run one Python service with .env loaded: scripts/run.sh api|worker
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ ! -x .venv/bin/uvicorn || ! -x .venv/bin/rq ]]; then
  echo "Local environment is missing. Run: make setup" >&2
  exit 1
fi
if [[ -f .env ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

case "${1:-}" in
  api)
    exec .venv/bin/uvicorn control_plane.main:app --reload --port "${API_PORT:-8000}"
    ;;
  worker)
    export OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES
    exec .venv/bin/rq worker scans --url "${REDIS_URL:-redis://localhost:56379/0}"
    ;;
  *)
    echo "usage: scripts/run.sh api|worker" >&2
    exit 2
    ;;
esac
