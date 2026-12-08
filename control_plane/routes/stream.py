"""SSE live log stream for scan runs."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Org, Run
from .runs import current_org

router_stream = APIRouter(prefix="/v1", tags=["stream"])

MAX_STREAM_SECONDS = 300
HEARTBEAT_INTERVAL = 15
POLL_INTERVAL = 0.5
# Concurrent streams one org may hold open on this process. Each stream is a
# long-lived connection, so without a cap any viewer can exhaust the API.
MAX_STREAMS_PER_ORG = 5
# org id -> start times of its open streams. Entries older than a stream's
# maximum life are ignored, so a stream that never ran its cleanup (client
# gone before the first byte) can't hold a slot forever.
_open_streams: dict[str, list[float]] = {}


def _live_streams(org_id: str) -> list[float]:
    cutoff = time.monotonic() - (MAX_STREAM_SECONDS + 30)
    live = [t for t in _open_streams.get(org_id, []) if t > cutoff]
    _open_streams[org_id] = live
    return live


def _release_stream(org_id: str, started: float) -> None:
    live = _open_streams.get(org_id, [])
    if started in live:
        live.remove(started)


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat()


def _event(event_type: str, data: dict) -> str:
    # Named SSE event (``event:`` line) so the browser dispatches it to the
    # matching addEventListener('log'|'phase'|'status'|'finding'|'done'|'error').
    payload = json.dumps({"type": event_type, "ts": _ts(), **data})
    return f"event: {event_type}\ndata: {payload}\n\n"


def _connect_redis():
    import os

    import redis as _redis

    redis_url = os.environ.get("REDIS_URL", "redis://localhost:6379")
    client = _redis.from_url(redis_url, decode_responses=True, socket_timeout=5)
    client.ping()
    return client


async def _stream_run(run_id: str, org_id: str, db: Session, started: float):
    try:
        async for chunk in _stream_run_inner(run_id, org_id, db):
            yield chunk
    finally:
        _release_stream(org_id, started)


async def _stream_run_inner(run_id: str, org_id: str, db: Session):
    # Blocking Redis and database calls run in a worker thread so one stream
    # can't stall the event loop for every other request.
    run = await asyncio.to_thread(
        lambda: db.query(Run).filter(Run.id == run_id, Run.org_id == org_id).first()
    )
    if run is None:
        yield _event("error", {"msg": "run not found"})
        return

    # Try Redis
    try:
        redis_client = await asyncio.to_thread(_connect_redis)
    except Exception:
        redis_client = None

    stream_key = f"pentra:stream:{run_id}"
    cursor = 0
    deadline = time.monotonic() + MAX_STREAM_SECONDS
    last_heartbeat = time.monotonic()

    while time.monotonic() < deadline:
        # Heartbeat
        if time.monotonic() - last_heartbeat > HEARTBEAT_INTERVAL:
            yield ": heartbeat\n\n"
            last_heartbeat = time.monotonic()

        # Poll Redis for new log lines
        if redis_client is not None:
            try:
                items = await asyncio.to_thread(redis_client.lrange, stream_key, cursor, cursor + 49)
                for item in items:
                    try:
                        payload = json.loads(item)
                        yield _event(payload.get("type", "log"), payload)
                    except Exception:
                        yield _event("log", {"msg": item})
                    cursor += 1
            except Exception:
                redis_client = None

        # Refresh run status from DB
        await asyncio.to_thread(db.refresh, run)
        status = run.status

        if status in ("completed", "failed", "cancelled"):
            yield _event("status", {"status": status})
            yield _event("done", {"status": status})
            return

        await asyncio.sleep(POLL_INTERVAL)

    yield _event("done", {"status": "timeout"})


@router_stream.get("/runs/{run_id}/stream")
async def stream_run_logs(
    run_id: str,
    db: Session = Depends(get_db),
    org: Org = Depends(current_org),
):
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    live = _live_streams(org.id)
    if len(live) >= MAX_STREAMS_PER_ORG:
        raise HTTPException(429, "Too many open log streams for this organization.")
    started = time.monotonic()
    live.append(started)

    return StreamingResponse(
        _stream_run(run_id, org.id, db, started),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )
