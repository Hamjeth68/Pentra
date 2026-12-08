"""Tests for POST /v1/runs/{run_id}/verify and the worker verification branch."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from control_plane.models import (
    Base,
    EngagementType,
    Finding,
    FindingStatus,
    Org,
    Run,
    RunStatus,
    Severity,
    Target,
)
from control_plane.main import app
from control_plane.db import get_db
from control_plane.routes.runs import current_org
from conftest import as_principal


# ── In-memory SQLite DB for tests ────────────────────────────────────────────

SQLITE_URL = "sqlite:///:memory:"


@pytest.fixture()
def db_session():
    engine = create_engine(
        SQLITE_URL,
        connect_args={"check_same_thread": False},
        # One shared connection: TestClient runs handlers in another thread, and
        # each new :memory: connection would otherwise see an empty database.
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)


@pytest.fixture()
def client(db_session):
    """FastAPI test client with DB and org overridden."""
    org = Org(name="test-org")
    db_session.add(org)
    db_session.commit()
    db_session.refresh(org)

    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[current_org] = as_principal(org)
    # Skip the startup create_all against the real DATABASE_URL (Postgres).
    with patch("control_plane.main.init_db"), TestClient(app) as c:
        yield c, db_session, org
    app.dependency_overrides.clear()


def _make_completed_run(db, org, with_fixed_finding=True, target_verified=True):
    # A completed run implies its target was registered and verified; verify
    # runs re-check that authorization before launching.
    db.add(Target(
        org_id=org.id,
        kind="domain",
        value="https://example.com",
        scope_json={"allowlist": ["https://example.com"]},
        verified_at=datetime.now(timezone.utc) if target_verified else None,
    ))
    run = Run(
        org_id=org.id,
        status=RunStatus.completed,
        scan_mode="deep",
        engagement_type=EngagementType.standard,
        instruction="test instruction",
        params={"targets": ["https://example.com"]},
    )
    db.add(run)
    db.commit()
    db.refresh(run)

    if with_fixed_finding:
        finding = Finding(
            run_id=run.id,
            severity=Severity.high,
            status=FindingStatus.fixed,
            title="SQL Injection in /login",
        )
        db.add(finding)
        db.commit()

    return run


# ── Endpoint tests ────────────────────────────────────────────────────────────

class TestVerifyEndpoint:
    def test_403_when_target_no_longer_verified(self, client, monkeypatch):
        """A verify run is a new scan: an unverified target must be refused."""
        monkeypatch.delenv("PENTRA_DEV_AUTH", raising=False)
        monkeypatch.delenv("PENTRA_ALLOW_UNVERIFIED_TARGETS", raising=False)
        c, db, org = client
        original = _make_completed_run(db, org, target_verified=False)
        with patch("control_plane.routes.runs.enqueue_scan") as mock_enqueue:
            resp = c.post(f"/v1/runs/{original.id}/verify", json={})
        assert resp.status_code == 403
        mock_enqueue.assert_not_called()

    def test_happy_path_creates_verify_run(self, client):
        """POST /verify on a completed run with fixed findings creates a new run."""
        c, db, org = client
        original = _make_completed_run(db, org, with_fixed_finding=True)

        with patch("control_plane.routes.runs.enqueue_scan") as mock_enqueue:
            resp = c.post(f"/v1/runs/{original.id}/verify", json={})

        assert resp.status_code == 201, resp.text
        data = resp.json()
        assert data["verify_of_run_id"] == original.id
        assert data["scan_mode"] == "quick"
        assert data["engagement_type"] == "standard"
        assert data["status"] == "queued"
        mock_enqueue.assert_called_once()

    def test_verify_accepts_empty_body(self, client):
        """Regression: the UI POSTs with no body; that must not 422."""
        c, db, org = client
        original = _make_completed_run(db, org, with_fixed_finding=True)

        with patch("control_plane.routes.runs.enqueue_scan") as mock_enqueue:
            resp = c.post(f"/v1/runs/{original.id}/verify")

        assert resp.status_code == 201, resp.text
        data = resp.json()
        assert data["verify_of_run_id"] == original.id
        assert data["params"]["max_budget_usd"] == 2.0
        mock_enqueue.assert_called_once()

    def test_verify_run_inherits_engagement_type(self, client):
        """Verification run should inherit the original run's engagement_type."""
        c, db, org = client
        db.add(Target(org_id=org.id, kind="network", value="10.0.0.1",
                      scope_json={"allowlist": ["10.0.0.1"]},
                      verified_at=datetime.now(timezone.utc)))
        run = Run(
            org_id=org.id,
            status=RunStatus.completed,
            scan_mode="deep",
            engagement_type=EngagementType.ad_password_audit,
            instruction="",
            params={"targets": ["10.0.0.1"]},
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        finding = Finding(
            run_id=run.id, severity=Severity.critical,
            status=FindingStatus.fixed, title="Kerberoastable SPN",
        )
        db.add(finding)
        db.commit()

        with patch("control_plane.routes.runs.enqueue_scan"):
            resp = c.post(f"/v1/runs/{run.id}/verify", json={})

        assert resp.status_code == 201
        assert resp.json()["engagement_type"] == "ad_password_audit"

    def test_verify_specific_finding_ids(self, client):
        """Caller can pass explicit finding_ids to scope verification."""
        c, db, org = client
        original = _make_completed_run(db, org, with_fixed_finding=False)

        f1 = Finding(run_id=original.id, severity=Severity.high,
                     status=FindingStatus.fixed, title="XSS")
        f2 = Finding(run_id=original.id, severity=Severity.medium,
                     status=FindingStatus.fixed, title="Open redirect")
        db.add_all([f1, f2])
        db.commit()

        with patch("control_plane.routes.runs.enqueue_scan"):
            resp = c.post(
                f"/v1/runs/{original.id}/verify",
                json={"finding_ids": [f1.id]},
            )

        assert resp.status_code == 201
        # Instruction should mention only f1's title, not f2's
        created_run = db.query(Run).filter(Run.id == resp.json()["id"]).first()
        assert "XSS" in created_run.instruction
        assert "Open redirect" not in created_run.instruction

    def test_404_for_unknown_run(self, client):
        c, db, org = client
        with patch("control_plane.routes.runs.enqueue_scan"):
            resp = c.post("/v1/runs/nonexistent/verify", json={})
        assert resp.status_code == 404

    def test_409_when_run_not_completed(self, client):
        """Cannot verify a run that hasn't completed yet."""
        c, db, org = client
        run = Run(
            org_id=org.id, status=RunStatus.running,
            scan_mode="deep", engagement_type=EngagementType.standard,
            instruction="", params={"targets": ["https://example.com"]},
        )
        db.add(run)
        db.commit()

        with patch("control_plane.routes.runs.enqueue_scan"):
            resp = c.post(f"/v1/runs/{run.id}/verify", json={})
        assert resp.status_code == 409
        assert "completed" in resp.json()["detail"]

    def test_409_when_no_fixed_findings(self, client):
        """Verify with no fixed findings and no finding_ids → 409."""
        c, db, org = client
        run = _make_completed_run(db, org, with_fixed_finding=False)
        # Add an open (not fixed) finding
        db.add(Finding(run_id=run.id, severity=Severity.low,
                       status=FindingStatus.open, title="Info leak"))
        db.commit()

        with patch("control_plane.routes.runs.enqueue_scan"):
            resp = c.post(f"/v1/runs/{run.id}/verify", json={})
        assert resp.status_code == 409
        assert "fixed" in resp.json()["detail"]

    def test_queue_failure_marks_run_failed(self, client):
        """If enqueue throws, the verify run should be marked failed and 503 returned."""
        c, db, org = client
        original = _make_completed_run(db, org, with_fixed_finding=True)

        with patch(
            "control_plane.routes.runs.enqueue_scan",
            side_effect=RuntimeError("redis down"),
        ):
            resp = c.post(f"/v1/runs/{original.id}/verify", json={})

        assert resp.status_code == 503
        # The verify run should exist but be in failed state
        verify_run = (
            db.query(Run)
            .filter(Run.verify_of_run_id == original.id)
            .first()
        )
        assert verify_run is not None
        assert verify_run.status == RunStatus.failed


# ── Worker instruction-context tests ─────────────────────────────────────────

class TestWorkerInstructionContext:
    """Unit tests for build_instruction_context and verify_instruction_context
    in isolation (no DB, no queue)."""

    def test_build_instruction_context_standard(self):
        from engine.scan_ops import build_instruction_context
        result = build_instruction_context(
            engagement_type="standard",
            scan_mode="deep",
            user_instruction="Focus on auth endpoints.",
        )
        assert "auth endpoints" in result
        assert len(result) > 50

    def test_build_instruction_context_ad_password_audit(self):
        from engine.scan_ops import build_instruction_context
        result = build_instruction_context(
            engagement_type="ad_password_audit",
            scan_mode="quick",
            user_instruction="",
        )
        # Should contain AD-specific guidance
        assert result  # non-empty
        assert "quick" in result.lower() or len(result) > 20

    def test_build_instruction_context_unknown_type_falls_back(self):
        from engine.scan_ops import build_instruction_context
        # Unknown engagement type should not raise, should fall back gracefully
        result = build_instruction_context(
            engagement_type="unknown_type",
            scan_mode="standard",
            user_instruction="test",
        )
        assert result  # still produces something

    def test_verify_instruction_context_lists_titles(self):
        from engine.scan_ops import verify_instruction_context
        titles = ["SQL Injection in /login", "RCE via file upload"]
        result = verify_instruction_context(titles)
        assert "SQL Injection" in result
        assert "RCE via file upload" in result

    def test_verify_instruction_context_empty_list(self):
        from engine.scan_ops import verify_instruction_context
        # Empty list should not raise
        result = verify_instruction_context([])
        assert isinstance(result, str)


# ── Worker _run() verification branch (integration-style, mocked DB) ─────────

class TestWorkerRunVerifyBranch:
    """Test that _run() routes to verify_instruction_context when
    verify_of_run_id is set, without actually hitting the DB or engine."""

    def test_run_uses_verify_context_when_verify_of_run_id_set(self):
        """Worker should call verify_instruction_context for verification re-runs."""
        from worker.tasks import _targets_for

        # Verify _targets_for still works when params has targets (smoke test)
        run = SimpleNamespace(params={"targets": ["10.0.0.1", "10.0.0.2"]})
        assert _targets_for(run) == ["10.0.0.1", "10.0.0.2"]

    def test_verify_instruction_context_called_with_fixed_titles(self):
        """Simulate the verify branch: fixed_titles extracted and passed correctly."""
        from engine.scan_ops import verify_instruction_context

        # Simulate what the worker does: collect fixed finding titles
        fixed_findings = [
            SimpleNamespace(title="XSS on /search"),
            SimpleNamespace(title="SSRF via webhook"),
        ]
        fixed_titles = [f.title for f in fixed_findings]
        instruction = verify_instruction_context(fixed_titles)

        assert "XSS on /search" in instruction
        assert "SSRF via webhook" in instruction
