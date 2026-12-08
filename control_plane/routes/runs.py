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

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import update
from sqlalchemy.orm import Session

from ..audit import audit
from ..auth import authenticate, require_role
from ..db import get_db
from ..models import (
    EngagementType,
    Finding,
    FindingStatus,
    Org,
    Role,
    Run,
    RunStatus,
)
from ..queue import check_quota_or_raise, check_run_budget_or_raise, enqueue_scan
from ..scope import ScopeError, resolve_authorized_scope
from ..schemas import FindingOut, FindingPatch, RunCreate, RunOut, VerifyRunCreate

router = APIRouter(prefix="/v1", tags=["runs"])
logger = logging.getLogger(__name__)

# Tenancy/identity dependency. Kept under the name `current_org` because every
# route (and the test suite) resolves it by this symbol; it now delegates to
# real API-key authentication (control_plane/auth.py). Write endpoints depend on
# require_role(...) instead, which shares the same resolution.
current_org = authenticate


_TERMINAL_STATUSES = (
    RunStatus.completed,
    RunStatus.failed,
    RunStatus.cancelled,
    RunStatus.timed_out,
)


def _assert_targets_authorized(db: Session, org: Org, targets: list[str]) -> None:
    """Refuse to scan a target this org has not registered AND verified.

    The worker repeats this check at execution time (control_plane.scope), so
    a target deleted or unverified while the run is queued is still refused.
    """
    try:
        resolve_authorized_scope(db, org.id, targets)
    except ScopeError as exc:
        raise HTTPException(
            403,
            f"{exc} Scanning a target you do not own or have written "
            "authorization to test is illegal.",
        ) from exc


# ── Run CRUD ──────────────────────────────────────────────────────────────────

@router.post("/runs", response_model=RunOut, status_code=201)
def create_run(
    body: RunCreate,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> Run:
    # 1. Quota gate BEFORE anything else, then the per-run spend and model
    #    limits (the worker trusts these params).
    check_quota_or_raise(db, org)
    check_run_budget_or_raise(org, body.max_budget_usd)
    from .llm import resolve_run_model  # local import: llm imports this module

    resolve_run_model(db, org, body.model)

    # 2. Target authorization gate — refuse unverified/unowned targets. The
    #    verified scope becomes the sandbox egress allowlist (worker/backend).
    _assert_targets_authorized(db, org, body.targets)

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
        # Don't store the exception text: it can carry the queue URL.
        logger.error("enqueue failed for run %s: %s", run.id, type(exc).__name__)
        run.error = "Could not enqueue scan: the scan queue is unavailable."
        db.commit()
        raise HTTPException(503, "scan queue is unavailable") from exc
    audit("run.create", org, request, run_id=run.id, targets=body.targets, model=body.model)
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
def cancel_run(
    run_id: str,
    request: Request,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> Run:
    run = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if run is None:
        raise HTTPException(404, "run not found")
    # Conditional UPDATE so a run the worker finishes concurrently is never
    # rewritten from 'completed' to 'cancelled'. The worker polls this status
    # while the engine runs, aborts the engine task when it sees 'cancelled',
    # and never overwrites it (worker.tasks._transition).
    result = db.execute(
        update(Run)
        .where(Run.id == run_id, Run.org_id == org.id, Run.status.notin_(_TERMINAL_STATUSES))
        .values(status=RunStatus.cancelled, ended_at=datetime.now(timezone.utc))
        .execution_options(synchronize_session=False)
    )
    db.commit()
    db.refresh(run)
    if result.rowcount != 1:
        raise HTTPException(409, f"run already {run.status.value}")
    audit("run.cancel", org, request, run_id=run_id)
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
    org: Org = Depends(require_role(Role.member)),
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
    request: Request,
    body: VerifyRunCreate | None = None,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> Run:
    """Launch a verification re-run — the Verify step of Find → Fix → Verify.

    The request body is optional: an empty POST re-tests every finding marked
    'fixed' with the default budget, the same as sending ``{}``.

    A verification run is a targeted re-test: it attempts to reproduce specific
    findings that the team has marked as fixed (status='fixed'). If the exploit
    no longer works, the finding is confirmed closed (status → 'verified').
    If it still works, the finding regresses (status → 'regressed').

    The verification run inherits targets and engagement_type from the original
    run. Its scan_mode is always 'quick' — it is scoped to re-testing known
    findings, not discovering new ones.
    """
    if body is None:
        body = VerifyRunCreate()

    # 1. Quota gate and per-run limits.
    check_quota_or_raise(db, org)
    check_run_budget_or_raise(org, body.max_budget_usd)

    # 2. Resolve the original run.
    original = db.query(Run).filter(Run.id == run_id, Run.org_id == org.id).first()
    if original is None:
        raise HTTPException(404, "run not found")
    if original.status not in (RunStatus.completed,):
        raise HTTPException(409, "verification requires a completed run")

    # A verification run is a new scan: the targets must still be verified.
    _assert_targets_authorized(db, org, (original.params or {}).get("targets", []))
    # The org's LLM configuration may have changed since the original run.
    from .llm import resolve_run_model  # local import: llm imports this module

    resolve_run_model(db, org, (original.params or {}).get("model"))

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
        logger.error("enqueue failed for run %s: %s", verify_run.id, type(exc).__name__)
        verify_run.error = "Could not enqueue verification scan: the scan queue is unavailable."
        db.commit()
        raise HTTPException(503, "scan queue is unavailable") from exc

    audit("run.verify", org, request, run_id=verify_run.id, original_run_id=original.id)
    return verify_run
