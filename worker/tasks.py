"""Worker task — dequeued by RQ. This is the data plane.

Runs one scan: flips run status, injects BYOK creds into THIS process env,
drives the engine via the adapter, streams events to the control plane, writes
findings + usage, tears down. The control-plane DB is written over a narrow
channel (here: direct SQLAlchemy; in prod prefer a signed webhook so the data
plane can't touch arbitrary tables).

SECURITY: the sandbox backend (worker.backend) is what actually isolates the
untrusted agent. This process orchestrates; the agent runs inside the sandbox.
"""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone

from control_plane.db import SessionLocal
from control_plane.models import Finding, Run, RunStatus, Severity, UsageEvent
from engine.adapter import ScanRequest, run_scan

# Register the isolation backend and select it for every scan in this worker.
from worker import backend as _backend  # noqa: E402

_backend.register()
os.environ.setdefault("STRIX_RUNTIME_BACKEND", "tenant-isolated")


def run_scan_job(run_id: str) -> None:
    """Entry point RQ calls. Sync wrapper around the async engine drive."""
    asyncio.run(_run(run_id))


async def _run(run_id: str) -> None:
    db = SessionLocal()
    try:
        run = db.get(Run, run_id)
        if run is None:
            return
        if run.status == RunStatus.cancelled:
            return

        run.status = RunStatus.running
        run.started_at = datetime.now(timezone.utc)
        db.commit()

        # BYOK: decrypt this org's LLM key and inject into the process env the
        # engine reads. NEVER log it. (Stub: read from env for local dev.)
        _inject_byok_creds(run.org_id)

        def on_event(event_type: str, payload) -> None:
            # TODO: push to control plane for the live run view (WS/SSE).
            pass

        def on_status(phase: str) -> None:
            # TODO: map engine phases -> RunStatus transitions for the UI.
            pass

        # NOTE: extend the Run model with a params JSON column to carry the real
        # targets/model/budget from the API request. Placeholder below.
        req = ScanRequest(
            scan_id=run.id,
            targets=_targets_for(run),
            instruction=run.instruction,
            scan_mode=run.scan_mode,
            model=os.environ.get("STRIX_LLM"),
            max_budget_usd=5.0,   # pull from plan/request in prod
        )

        summary = await run_scan(req, event_sink=on_event, status_sink=on_status)

        run.status = RunStatus.finalizing
        db.commit()

        _persist_findings(db, run, summary["findings"])
        _persist_usage(db, run, summary["usage"])

        run.status = RunStatus.completed
        run.ended_at = datetime.now(timezone.utc)
        db.commit()

    except Exception as exc:  # noqa: BLE001
        db.rollback()
        run = db.get(Run, run_id)
        if run is not None:
            run.status = RunStatus.failed
            run.error = str(exc)[:2000]
            run.ended_at = datetime.now(timezone.utc)
            db.commit()
        raise
    finally:
        db.close()


def _inject_byok_creds(org_id: str) -> None:
    # TODO: decrypt Secret(kind="llm_key") for org and set STRIX_LLM/LLM_API_KEY.
    return None


def _targets_for(run: Run) -> list[str]:
    # TODO: read from a params column / linked Target. Placeholder for scaffold.
    return []


def _persist_findings(db, run: Run, findings: list[dict]) -> None:
    for f in findings:
        db.add(
            Finding(
                run_id=run.id,
                severity=Severity(f.get("severity", "info")),
                cwe=f.get("cwe"),
                owasp=f.get("owasp"),
                title=f.get("title", "finding"),
                poc_ref=f.get("poc_ref"),
                dedupe_key=f.get("dedupe_key"),
            )
        )
    db.commit()


def _persist_usage(db, run: Run, usage: dict) -> None:
    run.tokens_in = usage.get("tokens_in", 0)
    run.tokens_out = usage.get("tokens_out", 0)
    run.cost_cents = usage.get("cost_cents", 0)
    db.add(
        UsageEvent(
            org_id=run.org_id,
            run_id=run.id,
            tokens=run.tokens_in + run.tokens_out,
            cost_cents=run.cost_cents,
        )
    )
    db.commit()
