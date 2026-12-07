"""Tests for the org-scoped GET/PATCH /v1/findings endpoints."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from control_plane.auth import authenticate
from control_plane.db import get_db
from control_plane.main import app
from control_plane.models import Base, Finding, FindingStatus, Org, Run, RunStatus, Severity
from control_plane.routes.runs import current_org
from conftest import as_principal


@pytest.fixture()
def client():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    org, other = Org(name="org"), Org(name="other")
    db.add_all([org, other])
    db.commit()

    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[current_org] = as_principal(org)
    app.dependency_overrides[authenticate] = as_principal(org)
    with patch("control_plane.main.init_db"), TestClient(app) as c:
        yield c, db, org, other
    app.dependency_overrides.clear()
    db.close()


def _finding(db, org, **kw):
    run = Run(org_id=org.id, status=RunStatus.completed, scan_mode="quick", params={"targets": ["x"]})
    db.add(run)
    db.commit()
    f = Finding(run_id=run.id, title=kw.pop("title", "t"), **kw)
    db.add(f)
    db.commit()
    return f


def test_list_maps_model_fields_to_dashboard_shape(client):
    c, db, org, _ = client
    _finding(
        db, org, title="SQLi", severity=Severity.high,
        attack_path_json=[{"step": 1, "host": "h", "action": "a", "result": "r"}],
        blast_radius_json={"reachable_hosts": ["db"]},
        fix_action={"type": "patch", "description": "Upgrade lib"},
    )
    r = c.get("/v1/findings")
    assert r.status_code == 200, r.text
    [f] = r.json()
    assert f["severity"] == "high" and f["status"] == "open"
    assert f["remediation"] == "Upgrade lib"
    assert f["fix_actions"] == [{"type": "patch", "description": "Upgrade lib", "references": []}]
    assert f["attack_steps"][0]["host"] == "h"
    assert f["blast_radius"] == {"reachable_hosts": ["db"]}
    assert f["description"] == "" and f["updated_at"]


def test_list_sorts_by_severity_and_scopes_to_org(client):
    c, db, org, other = client
    _finding(db, org, title="low", severity=Severity.low)
    _finding(db, org, title="crit", severity=Severity.critical)
    _finding(db, other, title="foreign", severity=Severity.critical)
    titles = [f["title"] for f in c.get("/v1/findings").json()]
    assert titles == ["crit", "low"]
    assert [f["title"] for f in c.get("/v1/findings?severity=low").json()] == ["low"]
    assert c.get("/v1/findings?severity=bogus").status_code == 422


def test_patch_by_id(client):
    c, db, org, other = client
    mine = _finding(db, org)
    foreign = _finding(db, other)
    r = c.patch(f"/v1/findings/{mine.id}", json={"status": "fixed"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "fixed"
    db.refresh(mine)
    assert mine.status == FindingStatus.fixed
    assert c.patch(f"/v1/findings/{foreign.id}", json={"status": "fixed"}).status_code == 404
