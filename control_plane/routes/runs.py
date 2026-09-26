"""Run endpoints — launch, list, get, cancel, findings, fix, verify.

The endpoints here implement the Find → Fix → Verify → Repeat loop:
  POST /v1/runs                           — launch a scan (Find)
  GET  /v1/runs/{id}/findings             — review validated findings
  PATCH /v1/runs/{id}/findings/{fid}      — triage / mark fixed (Fix)
  POST /v1/runs/{id}/verify               — launch a verification re-run (Verify)

Auth is stubbed to a single dev org (see deps.current_org). Replace with real
authN/authZ (JWT/session + org membership + RBAC) before exposing this.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import (
    EngagementType,
    Finding,
    FindingStatus,
    Org,
    Run,
    RunStatus,
    Target,
)
from ..queue import check_quota_or_raise, enqueue_scan
from ..schemas import FindingOut, FindingPatch, RunCreate, RunOut, VerifyRunCreate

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


# ── Run CRUD ──────────────────────────────────────────────────────────────────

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
        engagement_type=body.engagement_type,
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


# ── Findings ──────────────────────────────────────────────────────────────────

@router.get("/runs/{run_id}/findings", response_model=list[FindingOut])
def run_findings(run_id: str, db: Session = Depends(get_db), org: Org = Depends(current_org)) -> list[Finding]:
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    return db.query(Finding).filter(Finding.run_id == run_id).all()


@router.patch("/runs/{run_id}/findings/{finding_id}", response_model=FindingOut)
def patch_finding(
    run_id: str,
    finding_id: str,
    body: FindingPatch,
    db: Session = Depends(get_db),
    org: Org = Depends(current_org),
) -> Finding:
    """Triage a finding or record that a fix has been applied (the Fix step).

    Set status='fixed' and optionally include fix_action details (patch version,
    config change, firewall rule). The UI can then offer a 1-click Verify button
    that calls POST /runs/{run_id}/verify.
    """
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    finding = db.query(Finding).filter(Finding.id == finding_id, Finding.run_id == run_id).first()
    if finding is None:
        raise HTTPException(404, "finding not found")

    if body.status is not None:
        finding.status = FindingStatus(body.status)
    if body.fix_action is not None:
        finding.fix_action = body.fix_action

    db.commit()
    db.refresh(finding)
    return finding


# ── Find → Fix → Verify loop ──────────────────────────────────────────────────

@router.post("/runs/{run_id}/verify", response_model=RunOut, status_code=201)
def create_verify_run(
    run_id: str,
    body: VerifyRunCreate,
    db: Session = Depends(get_db),
    org: Org = Depends(current_org),
) -> Run:
    """Launch a verification re-run — the Verify step of Find → Fix → Verify.

    A verification run is a targeted re-test: it attempts to reproduce specific
    findings that the team has marked as fixed (status='fixed'). If the exploit
    no longer works, the finding is confirmed closed (status → 'verified').
    If it still works, the finding regresses (status → 'regressed').

    The verification run inherits targets and engagement_type from the original
    run. Its scan_mode is always 'quick' — it is scoped to re-testing known
    findings, not discovering new ones.
    """
    # 1. Quota gate.
    check_quota_or_raise(org.id)

    # 2. Resolve the original run.
    original = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if original is None:
        raise HTTPException(404, "run not found")
    if original.status not in (RunStatus.completed,):
        raise HTTPException(409, "verification requires a completed run")

    # 3. Resolve which findings to re-test.
    if body.finding_ids:
        findings = (
            db.query(Finding)
            .filter(Finding.run_id == run_id, Finding.id.in_(body.finding_ids))
            .all()
        )
        if not findings:
            raise HTTPException(404, "no matching findings found")
    else:
        findings = (
            db.query(Finding)
            .filter(Finding.run_id == run_id, Finding.status == FindingStatus.fixed)
            .all()
        )
        if not findings:
            raise HTTPException(409, "no fixed findings to verify in this run")

    # 4. Build the verification instruction.
    from engine.scan_ops import verify_instruction_context
    verify_instruction = verify_instruction_context([f.title for f in findings])

    # 5. Create and enqueue the verification run.
    verify_run = Run(
        org_id=org.id,
        status=RunStatus.queued,
        scan_mode="quick",          # verification is targeted, not a full rescan
        engagement_type=original.engagement_type,
        verify_of_run_id=original.id,
        instruction=verify_instruction,
        params={
            "targets": original.params.get("targets", []),
            "model": original.params.get("model"),
            "max_budget_usd": body.max_budget_usd,
            "max_turns": body.max_turns,
            "verify_finding_ids": [f.id for f in findings],
        },
    )
    db.add(verify_run)
    db.commit()
    db.refresh(verify_run)

    try:
        enqueue_scan(verify_run.id)
    except Exception as exc:
        verify_run.status = RunStatus.failed
        verify_run.error = f"Could not enqueue verification scan: {exc}"
        db.commit()
        raise HTTPException(503, "scan queue is unavailable") from exc

    return verify_run
