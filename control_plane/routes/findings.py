"""Global findings endpoints — cross-run, org-scoped listing and triage."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import case
from sqlalchemy.orm import Session

from ..auth import require_role
from ..db import get_db
from ..models import Finding, FindingStatus, Org, Role, Run, Severity
from ..schemas import FindingPatch
from .runs import current_org

router = APIRouter(prefix="/v1", tags=["findings"])

_SEV_RANK = case(
    {Severity.critical: 0, Severity.high: 1, Severity.medium: 2, Severity.low: 3, Severity.info: 4},
    value=Finding.severity,
    else_=99,
)


def _enum_value(value: Any) -> Any:
    return value.value if hasattr(value, "value") else value


def _to_api(f: Finding) -> dict[str, Any]:
    """Shape a Finding row for the dashboard's ApiFinding type.

    The model has no free-text description/remediation columns: remediation and
    references come from fix_action, and description stays empty until the
    engine persists one.
    """
    fix = dict(f.fix_action or {})
    if fix:
        fix["references"] = fix.get("references") or []
    return {
        "id": f.id,
        "run_id": f.run_id,
        "title": f.title,
        "severity": _enum_value(f.severity),
        "status": _enum_value(f.status),
        "cwe": f.cwe,
        "owasp": f.owasp,
        "cvss_score": f.cvss_score,
        "poc_ref": f.poc_ref,
        "description": "",
        "remediation": fix.get("description", ""),
        "references": fix.get("references", []),
        "attack_steps": f.attack_path_json or [],
        "blast_radius": f.blast_radius_json or {},
        "fix_actions": [fix] if fix else [],
        "fix_verified_at": f.fix_verified_at,
        "created_at": f.created_at,
        "updated_at": f.fix_verified_at or f.created_at,
    }


def _org_findings(db: Session, org: Org):
    return db.query(Finding).join(Run, Finding.run_id == Run.id).filter(Run.org_id == org.id)


@router.get("/findings")
def list_findings(
    severity: str | None = Query(None),
    status: str | None = Query(None),
    run_id: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    org: Org = Depends(current_org),
) -> list[dict[str, Any]]:
    q = _org_findings(db, org)
    if severity:
        try:
            q = q.filter(Finding.severity == Severity(severity))
        except ValueError:
            raise HTTPException(422, f"unknown severity: {severity}") from None
    if status:
        try:
            q = q.filter(Finding.status == FindingStatus(status))
        except ValueError:
            raise HTTPException(422, f"unknown status: {status}") from None
    if run_id:
        q = q.filter(Finding.run_id == run_id)

    # Sort in SQL so pagination pages through the severity order.
    findings = q.order_by(_SEV_RANK, Finding.created_at.desc()).offset(offset).limit(limit).all()
    return [_to_api(f) for f in findings]


@router.patch("/findings/{finding_id}")
def patch_finding(
    finding_id: str,
    body: FindingPatch,
    db: Session = Depends(get_db),
    org: Org = Depends(require_role(Role.member)),
) -> dict[str, Any]:
    """Triage a finding by id without knowing its run (dashboard 'Mark fixed')."""
    finding = _org_findings(db, org).filter(Finding.id == finding_id).first()
    if finding is None:
        raise HTTPException(404, "finding not found")

    if body.status is not None:
        finding.status = FindingStatus(body.status)
    if body.fix_action is not None:
        finding.fix_action = body.fix_action

    db.commit()
    db.refresh(finding)
    return _to_api(finding)
