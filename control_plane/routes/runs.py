"""Run endpoints — launch, list, get, cancel, findings.

Auth is stubbed to a single dev org (see deps.current_org). Replace with real
authN/authZ (JWT/session + org membership + RBAC) before exposing this.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import Finding, Org, Run, RunStatus, Target
from ..queue import check_quota_or_raise, enqueue_scan
from ..schemas import FindingOut, RunCreate, RunOut

router = APIRouter(prefix="/v1", tags=["runs"])


def current_org(db: Session = Depends(get_db)) -> Org:
    """DEV STUB: returns (or creates) a single dev org.

    Replace with: resolve API key / session -> user -> org, and check the user's
    role allows launching runs.
    """
    org = db.query(Org).first()
    if org is None:
        org = Org(name="dev-org")
        db.add(org)
        db.commit()
        db.refresh(org)
    return org


@router.post("/runs", response_model=RunOut, status_code=201)
def create_run(body: RunCreate, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> Run:
    # 1. Quota gate BEFORE anything else.
    check_quota_or_raise(org.id)

    # 2. Target authorization gate. In production, refuse targets whose ownership
    #    is not verified for this org (see Target.verified_at + scope_json).
    #    The verified scope becomes the sandbox egress allowlist.
    #    Stubbed here to allow local dev.

    run = Run(
        org_id=org.id,
        status=RunStatus.queued,
        scan_mode=body.scan_mode,
        instruction=body.instruction,
        params={
            "targets": body.targets,
            "model": body.model,
            "max_budget_usd": body.max_budget_usd,
            "max_turns": body.max_turns,
        },
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    try:
        enqueue_scan(run.id)
    except Exception as exc:
        run.status = RunStatus.failed
        run.error = f"Could not enqueue scan: {exc}"
        db.commit()
        raise HTTPException(503, "scan queue is unavailable") from exc
    return run


@router.get("/runs", response_model=list[RunOut])
def list_runs(db: Session = Depends(get_db), org: Org = Depends(current_org)) -> list[Run]:
    return db.query(Run).filter(Run.org_id == org.id).order_by(Run.created_at.desc()).all()


@router.get("/runs/{run_id}", response_model=RunOut)
def get_run(run_id: str, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> Run:
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    return run


@router.post("/runs/{run_id}/cancel", response_model=RunOut)
def cancel_run(run_id: str, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> Run:
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    if run.status in (RunStatus.completed, RunStatus.failed, RunStatus.cancelled):
        raise HTTPException(409, f"run already {run.status.value}")
    run.status = RunStatus.cancelled
    db.commit()
    db.refresh(run)
    # TODO: signal the worker/sandbox to tear down (queue message or Temporal cancel).
    return run


@router.get("/runs/{run_id}/findings", response_model=list[FindingOut])
def run_findings(run_id: str, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> list[Finding]:
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    return db.query(Finding).filter(Finding.run_id == run_id).all()
