"""Tier-0 security tests: API-key auth, RBAC, secret sealing, quota, target gate."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from control_plane import crypto
from control_plane.auth import generate_api_key, hash_key
from control_plane.db import get_db
from control_plane.main import app
from control_plane.models import ApiKey, Base, Org, Plan, Role, Run, RunStatus, Target, UsageEvent
from control_plane.queue import check_quota_or_raise


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    s = Session()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture()
def auth_client(db_session, monkeypatch):
    """Client with REAL auth (dev bypass OFF) and an owner API key seeded."""
    monkeypatch.delenv("PENTRA_DEV_AUTH", raising=False)
    monkeypatch.delenv("PENTRA_ALLOW_UNVERIFIED_TARGETS", raising=False)
    monkeypatch.delenv("AUTO_VERIFY_TARGETS", raising=False)

    org = Org(name="secure-org", plan=Plan.free)
    db_session.add(org)
    db_session.flush()
    plaintext, key_hash = generate_api_key()
    db_session.add(ApiKey(org_id=org.id, hash=key_hash, scopes={"role": "owner"}))
    db_session.commit()

    app.dependency_overrides[get_db] = lambda: db_session
    from unittest.mock import patch
    with patch("control_plane.main.init_db"), TestClient(app) as c:
        yield c, db_session, org, plaintext
    app.dependency_overrides.clear()


# ── Secret sealing ─────────────────────────────────────────────────────────────

def test_crypto_roundtrip_aesgcm(monkeypatch):
    monkeypatch.setenv("SECRET_ENC_KEY", crypto.generate_key())
    token = crypto.encrypt("sk-super-secret")
    assert token.startswith("v1:")
    assert "sk-super-secret" not in token          # not plaintext/base64-visible
    assert crypto.decrypt(token) == "sk-super-secret"


def test_crypto_reads_legacy_base64(monkeypatch):
    import base64
    monkeypatch.setenv("SECRET_ENC_KEY", crypto.generate_key())
    legacy = base64.b64encode(b"old-key").decode()
    assert crypto.decrypt(legacy) == "old-key"      # backward compatible


# ── API-key auth ────────────────────────────────────────────────────────────────

def test_request_without_key_is_401(auth_client):
    c, *_ = auth_client
    assert c.get("/v1/runs").status_code == 401


def test_request_with_bad_key_is_401(auth_client):
    c, *_ = auth_client
    r = c.get("/v1/runs", headers={"Authorization": "Bearer pk_not_a_real_key"})
    assert r.status_code == 401


def test_valid_key_authorizes_and_scopes_to_org(auth_client):
    c, db, org, key = auth_client
    r = c.get("/v1/runs", headers={"Authorization": f"Bearer {key}"})
    assert r.status_code == 200
    # last_used_at is stamped on use.
    assert db.query(ApiKey).first().last_used_at is not None


def test_viewer_role_cannot_launch_runs(auth_client):
    c, db, org, _owner_key = auth_client
    viewer_plain, viewer_hash = generate_api_key()
    db.add(ApiKey(org_id=org.id, hash=viewer_hash, scopes={"role": "viewer"}))
    db.add(Target(org_id=org.id, kind="domain", value="https://ok.example.com",
                  scope_json={}, verified_at=__import__("datetime").datetime.now(
                      __import__("datetime").timezone.utc)))
    db.commit()
    r = c.post("/v1/runs", headers={"Authorization": f"Bearer {viewer_plain}"},
               json={"targets": ["https://ok.example.com"]})
    assert r.status_code == 403


# ── Target authorization gate ────────────────────────────────────────────────

def test_run_against_unverified_target_is_blocked(auth_client):
    c, db, org, key = auth_client
    r = c.post("/v1/runs", headers={"Authorization": f"Bearer {key}"},
               json={"targets": ["https://not-registered.example.com"]})
    assert r.status_code == 403
    assert "not authorized" in r.text.lower()


# ── Quota ────────────────────────────────────────────────────────────────────

def test_quota_blocks_over_run_cap(db_session):
    org = Org(name="capped", plan=Plan.free)
    db_session.add(org)
    db_session.flush()
    for _ in range(10):  # free cap is 10 runs/month
        db_session.add(Run(org_id=org.id, status=RunStatus.completed, params={}))
    db_session.commit()
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        check_quota_or_raise(db_session, org)
    assert exc.value.status_code == 429


def test_quota_blocks_over_spend_cap(db_session):
    org = Org(name="spender", plan=Plan.free)
    db_session.add(org)
    db_session.flush()
    run = Run(org_id=org.id, status=RunStatus.completed, params={})
    db_session.add(run)
    db_session.flush()
    db_session.add(UsageEvent(org_id=org.id, run_id=run.id, tokens=0, cost_cents=600))
    db_session.commit()
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as exc:
        check_quota_or_raise(db_session, org)
    assert exc.value.status_code == 402


# ── Provider-error classification (clean failure UX) ─────────────────────────

def test_provider_errors_are_classified_cleanly():
    from worker.tasks import _classify_failure
    assert "out of credits" in _classify_failure(Exception("OpenrouterException 402 requires more credits"))
    assert "API key" in _classify_failure(Exception("401 invalid api key"))
    assert "rate-limited" in _classify_failure(Exception("429 rate limit"))
    # Unknown errors are bounded, not a 50KB dump.
    assert len(_classify_failure(Exception("x" * 10000))) < 1000


def test_model_refusal_is_classified_cleanly():
    from worker.tasks import _classify_failure

    class ModelRefusalError(Exception):
        """Stand-in for agents.exceptions.ModelRefusalError (matched by name)."""

    msg = _classify_failure(
        ModelRefusalError("Model refused to produce output: Response withheld by the provider's content filter.")
    )
    assert "content filter" in msg
    assert "ModelRefusalError" not in msg
