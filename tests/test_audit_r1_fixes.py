"""Regression tests for security audit R1 findings (.security-audit/FINDINGS.md).

Each test fails if the matching flaw comes back.
"""

from __future__ import annotations

import base64
import logging
from datetime import datetime, timezone
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from conftest import as_principal
from control_plane import crypto
from control_plane.auth import authenticate, generate_api_key
from control_plane.db import get_db
from control_plane.main import app
from control_plane.models import (
    ApiKey, AssetType, Base, LlmConfig, LlmProvider, Org, Plan, Role, Secret, Target,
)
from control_plane.routes import llm as llm_routes
from control_plane.routes import targets as target_routes

KEY_MARKER = "AIzaSECRETVALUEDONOTLEAK1234567890abcd"


@pytest.fixture()
def db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                           poolclass=StaticPool)
    Base.metadata.create_all(engine)
    s = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    yield s
    s.close()


@pytest.fixture()
def org(db):
    o = Org(name="o", plan=Plan.free)
    db.add(o)
    db.commit()
    return o


@pytest.fixture()
def client_for(db, monkeypatch):
    monkeypatch.setenv("SECRET_ENC_KEY", crypto.generate_key())
    for flag in ("PENTRA_DEV_AUTH", "AUTO_VERIFY_TARGETS", "PENTRA_ALLOW_UNVERIFIED_TARGETS"):
        monkeypatch.delenv(flag, raising=False)

    def make(dep):
        app.dependency_overrides[get_db] = lambda: db
        app.dependency_overrides[authenticate] = dep
        return TestClient(app)

    with patch("control_plane.main.init_db"):
        yield make
    app.dependency_overrides.clear()


def _verified_target(db, org, value="https://ok.example.com"):
    t = Target(org_id=org.id, kind="domain", asset_type=AssetType.web_app.value, value=value,
               scope_json={"allowlist": [value], "verification_token": "pentra-verify-x"},
               verified_at=datetime.now(timezone.utc))
    db.add(t)
    db.commit()
    return t


# SEC-011: a principal with no resolved role must not pass write checks.
def test_missing_role_is_treated_as_viewer(client_for, org):
    c = client_for(lambda: org)  # resolves the org but sets no role
    r = c.post("/v1/targets", json={"value": "https://x.example.com"})
    assert r.status_code == 403


# SEC-006: the Google key goes in a header, and test errors never echo the URL.
def test_google_key_sent_in_header_not_url():
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen["headers"] = kwargs.get("headers", {})
        req = httpx.Request("POST", url)
        return httpx.Response(200, request=req, json={
            "candidates": [{"content": {"parts": [{"text": "pong"}]}}]})

    with patch.object(llm_routes.httpx, "post", side_effect=fake_post):
        llm_routes._ping_google(KEY_MARKER)
    assert KEY_MARKER not in seen["url"]
    assert seen["headers"].get("x-goog-api-key") == KEY_MARKER


def test_key_test_error_does_not_echo_request_url(client_for, db, org):
    c = client_for(as_principal(org, Role.member))
    sec = Secret(org_id=org.id, kind="llm_key:openrouter", ciphertext=crypto.encrypt("sk-or-v1-zzzzzzzzzz"))
    db.add(sec)
    db.flush()
    db.add(LlmConfig(org_id=org.id, provider=LlmProvider.openrouter,
                     model_id="openrouter/z-ai/glm-5.3", key_secret_id=sec.id))
    db.commit()
    # Build the error the way httpx does, so its message carries the request URL.
    req = httpx.Request("POST", f"https://provider.example/v1?key={KEY_MARKER}")
    with pytest.raises(httpx.HTTPStatusError) as caught:
        httpx.Response(403, request=req).raise_for_status()
    assert KEY_MARKER in str(caught.value)
    with patch.object(llm_routes, "_ping_openrouter", side_effect=caught.value):
        r = c.post("/v1/llm/config/test")
    assert r.status_code == 502
    assert KEY_MARKER not in r.text


# SEC-007: a run can't pick a paid model, or an unbounded budget, the org doesn't pay for.
def test_platform_org_cannot_run_paid_model(client_for, db, org):
    c = client_for(as_principal(org, Role.member))
    _verified_target(db, org)
    r = c.post("/v1/runs", json={"targets": ["https://ok.example.com"],
                                 "model": "openrouter/openai/gpt-4o"})
    assert r.status_code == 422
    assert "free models" in r.text


def test_run_budget_above_plan_cap_is_rejected(client_for, db, org):
    c = client_for(as_principal(org, Role.member))
    _verified_target(db, org)
    r = c.post("/v1/runs", json={"targets": ["https://ok.example.com"], "max_budget_usd": 10_000})
    assert r.status_code == 422
    assert "max_budget_usd" in r.text


def test_byok_org_cannot_run_other_providers_model(client_for, db, org):
    c = client_for(as_principal(org, Role.member))
    _verified_target(db, org)
    sec = Secret(org_id=org.id, kind="llm_key:groq", ciphertext=crypto.encrypt("gsk_aaaaaaaaaaaaaaaa"))
    db.add(sec)
    db.flush()
    db.add(LlmConfig(org_id=org.id, provider=LlmProvider.groq, model_id="groq/openai/gpt-oss-20b",
                     key_secret_id=sec.id))
    db.commit()
    r = c.post("/v1/runs", json={"targets": ["https://ok.example.com"],
                                 "model": "anthropic/claude-opus-5-5"})
    assert r.status_code == 422


# SEC-009: no SECRET_ENC_KEY means no secret storage, unless explicitly in local dev.
def test_crypto_fails_closed_without_key(monkeypatch):
    for flag in ("SECRET_ENC_KEY", "PENTRA_DEV_AUTH", "PENTRA_ALLOW_PLAINTEXT_SECRETS"):
        monkeypatch.delenv(flag, raising=False)
    with pytest.raises(crypto.SecretStorageNotConfigured):
        crypto.encrypt("sk-live-thing")


def test_crypto_plaintext_only_with_explicit_dev_flag(monkeypatch):
    monkeypatch.delenv("SECRET_ENC_KEY", raising=False)
    monkeypatch.setenv("PENTRA_ALLOW_PLAINTEXT_SECRETS", "true")
    assert crypto.encrypt("abc") == base64.b64encode(b"abc").decode()


# SEC-012: the key preview never shows the start of the key.
def test_key_preview_shows_only_last_four():
    key = "sk-ant-api03-abcdefghijklmnop-WXYZ"
    preview = llm_routes._mask(key)
    assert preview.endswith("WXYZ")
    assert "sk-ant" not in preview
    assert llm_routes._mask("short-key-12") == "••••••••"


# SEC-013: finding references must be http(s) links.
def test_fix_action_rejects_non_http_references(client_for, db, org):
    from control_plane.models import Finding, Run, RunStatus, Severity
    c = client_for(as_principal(org, Role.member))
    run = Run(org_id=org.id, status=RunStatus.completed, scan_mode="quick",
              engagement_type="standard", instruction="", params={"targets": []})
    db.add(run)
    db.flush()
    f = Finding(run_id=run.id, title="t", severity=Severity.low)
    db.add(f)
    db.commit()
    bad = c.patch(f"/v1/findings/{f.id}", json={"fix_action": {"references": ["javascript:alert(1)"]}})
    assert bad.status_code == 422
    ok = c.patch(f"/v1/findings/{f.id}", json={"fix_action": {"references": ["https://owasp.org"]}})
    assert ok.status_code == 200


# SEC-017: unclassified failures don't store raw exception text.
def test_unclassified_failure_hides_raw_text():
    from worker.tasks import _classify_failure
    msg = _classify_failure(RuntimeError(f"weird failure url=https://x/?key={KEY_MARKER}"))
    assert KEY_MARKER not in msg
    assert "RuntimeError" in msg


# SEC-018: security-relevant actions write an audit record.
def test_api_key_creation_is_audited(client_for, org, caplog):
    c = client_for(as_principal(org, Role.admin))
    with caplog.at_level(logging.INFO, logger="pentra.audit"):
        r = c.post("/v1/api-keys", json={"name": "ci", "role": "member"})
    assert r.status_code == 201
    records = [rec.getMessage() for rec in caplog.records if rec.name == "pentra.audit"]
    assert any('"action": "api_key.create"' in m for m in records)
    assert not any(r.json()["key"] in m for m in records)  # the key itself is never logged


# SEC-019: API docs are not served unless in dev mode or explicitly enabled.
def test_docs_disabled_by_default(client_for, org):
    c = client_for(as_principal(org))
    assert c.get("/docs").status_code == 404
    assert c.get("/openapi.json").status_code == 404


# SEC-020: ownership checks for one target are rate-limited.
def test_ownership_check_is_rate_limited(client_for, db, org):
    c = client_for(as_principal(org, Role.member))
    t = Target(org_id=org.id, kind="domain", asset_type=AssetType.web_app.value,
               value="https://ratelimit.example.com",
               scope_json={"allowlist": ["https://ratelimit.example.com"], "verification_token": "tok"})
    db.add(t)
    db.commit()
    target_routes._last_verify_attempt.clear()
    with patch.object(target_routes, "_verify_http_ownership", return_value=False):
        first = c.post(f"/v1/targets/{t.id}/verify")
        second = c.post(f"/v1/targets/{t.id}/verify")
    assert first.status_code == 422
    assert second.status_code == 429


# Variant of SEC-011: an API key carrying an unknown role gets the least access.
def test_api_key_with_unknown_role_is_viewer(db, monkeypatch):
    for flag in ("PENTRA_DEV_AUTH",):
        monkeypatch.delenv(flag, raising=False)
    o = Org(name="k")
    db.add(o)
    db.flush()
    plain, h = generate_api_key()
    db.add(ApiKey(org_id=o.id, hash=h, scopes={"role": "superuser"}))
    db.commit()
    app.dependency_overrides[get_db] = lambda: db
    try:
        with patch("control_plane.main.init_db"), TestClient(app) as c:
            r = c.post("/v1/targets", headers={"Authorization": f"Bearer {plain}"},
                       json={"value": "https://x.example.com"})
    finally:
        app.dependency_overrides.clear()
    assert r.status_code == 403
