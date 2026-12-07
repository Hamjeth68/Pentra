"""Settings-page flow: one stored key per provider, switching keeps key + model consistent."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from control_plane import crypto
from control_plane.auth import authenticate
from control_plane.db import get_db
from control_plane.main import app
from control_plane.models import Base, LlmConfig, LlmProvider, Org, Secret
from control_plane.routes.runs import current_org
from conftest import as_principal


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("SECRET_ENC_KEY", crypto.generate_key())
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    org = Org(name="org")
    db.add(org)
    db.commit()
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[current_org] = as_principal(org)
    app.dependency_overrides[authenticate] = as_principal(org)
    with patch("control_plane.main.init_db"), TestClient(app) as c:
        yield c, db, org
    app.dependency_overrides.clear()
    db.close()


def _active_key(db, org) -> str:
    cfg = db.query(LlmConfig).filter_by(org_id=org.id).one()
    return crypto.decrypt(db.get(Secret, cfg.key_secret_id).ciphertext)


def test_save_key_activates_provider_and_picks_matching_model(client):
    c, db, org = client
    r = c.put("/v1/llm/key", json={"provider": "anthropic", "key": "sk-ant-aaaaaaaaaaaa"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["provider"] == "anthropic"
    assert body["model_id"] == "anthropic/claude-sonnet-5-5"
    assert body["has_key"] and body["saved_key_providers"] == ["anthropic"]


def test_keys_are_kept_per_provider_and_switching_reuses_them(client):
    c, db, org = client
    c.put("/v1/llm/key", json={"provider": "openrouter", "key": "sk-or-v1-oooooooooo"})
    c.put("/v1/llm/key", json={"provider": "anthropic", "key": "sk-ant-aaaaaaaaaaaa"})
    assert _active_key(db, org) == "sk-ant-aaaaaaaaaaaa"

    r = c.put("/v1/llm/config", json={"provider": "openrouter", "model_id": "openrouter/openai/gpt-4o"})
    assert r.status_code == 200, r.text
    assert r.json()["saved_key_providers"] == ["anthropic", "openrouter"]
    assert _active_key(db, org) == "sk-or-v1-oooooooooo"

    # Re-saving a provider's key replaces it rather than adding another.
    c.put("/v1/llm/key", json={"provider": "openrouter", "key": "sk-or-v1-newnewnewn"})
    assert db.query(Secret).filter(Secret.kind == "llm_key:openrouter").count() == 1
    assert _active_key(db, org) == "sk-or-v1-newnewnewn"
    # Model stays when it already belongs to the provider.
    assert c.get("/v1/llm/config").json()["model_id"] == "openrouter/openai/gpt-4o"


def test_selecting_model_without_saved_key_has_no_key(client):
    c, _, _ = client
    r = c.put("/v1/llm/config", json={"provider": "openai", "model_id": "openai/gpt-4o-mini"})
    assert r.status_code == 200
    assert r.json()["has_key"] is False


def test_model_must_match_provider(client):
    c, _, _ = client
    r = c.put("/v1/llm/config", json={"provider": "anthropic", "model_id": "openai/gpt-4o-mini"})
    assert r.status_code == 422


def test_legacy_unlabelled_key_is_adopted(client):
    c, db, org = client
    sec = Secret(org_id=org.id, kind="llm_key", ciphertext=crypto.encrypt("sk-or-v1-legacyxxxx"))
    db.add(sec)
    db.flush()
    db.add(LlmConfig(org_id=org.id, provider=LlmProvider.openrouter,
                     model_id="openrouter/z-ai/glm-5.3", key_secret_id=sec.id))
    db.commit()
    assert c.get("/v1/llm/config").json()["saved_key_providers"] == ["openrouter"]
    c.put("/v1/llm/key", json={"provider": "anthropic", "key": "sk-ant-aaaaaaaaaaaa"})
    c.put("/v1/llm/config", json={"provider": "openrouter", "model_id": "openrouter/z-ai/glm-5.3"})
    assert _active_key(db, org) == "sk-or-v1-legacyxxxx"


def test_remove_inactive_provider_key_keeps_active_setup(client):
    c, db, org = client
    c.put("/v1/llm/key", json={"provider": "openrouter", "key": "sk-or-v1-oooooooooo"})
    c.put("/v1/llm/key", json={"provider": "anthropic", "key": "sk-ant-aaaaaaaaaaaa"})
    r = c.delete("/v1/llm/config/key?provider=openrouter")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["provider"] == "anthropic" and body["has_key"]
    assert body["saved_key_providers"] == ["anthropic"]
    assert c.delete("/v1/llm/config/key?provider=openrouter").status_code == 404


def test_remove_active_provider_key_reverts_to_platform(client):
    c, _, _ = client
    c.put("/v1/llm/key", json={"provider": "anthropic", "key": "sk-ant-aaaaaaaaaaaa"})
    body = c.delete("/v1/llm/config/key?provider=anthropic").json()
    assert body["provider"] == "platform" and not body["has_key"] and body["saved_key_providers"] == []


def test_balance_openrouter_and_unsupported(client):
    c, _, _ = client
    assert c.get("/v1/llm/balance?provider=anthropic").json()["supported"] is False
    assert c.get("/v1/llm/balance?provider=openrouter").status_code == 404   # no key yet
    c.put("/v1/llm/key", json={"provider": "openrouter", "key": "sk-or-v1-oooooooooo"})

    class R:
        def __init__(self, data): self.status_code, self._d = 200, data
        def json(self): return self._d

    def fake_get(url, **_):
        if url.endswith("/credits"):
            return R({"data": {"total_credits": 10, "total_usage": 2.5}})
        return R({"data": {"is_free_tier": False}})

    with patch("control_plane.routes.llm.httpx.get", side_effect=fake_get):
        b = c.get("/v1/llm/balance?provider=openrouter").json()
    assert b == {"provider": "openrouter", "supported": True, "total_credits_usd": 10.0,
                 "total_usage_usd": 2.5, "remaining_usd": 7.5, "is_free_tier": False, "note": None}


LOCAL_MODEL = "ollama_chat/pentra-qwen3:4b"


def test_local_models_hidden_and_refused_by_default(client, monkeypatch):
    c, db, org = client
    monkeypatch.delenv("PENTRA_LOCAL_MODELS", raising=False)
    ids = [m["model_id"] for m in c.get("/v1/llm/models").json()]
    assert LOCAL_MODEL not in ids
    r = c.put("/v1/llm/config", json={"provider": "ollama", "model_id": LOCAL_MODEL})
    assert r.status_code == 422


def test_local_model_runs_without_key_when_enabled(client, monkeypatch):
    from control_plane.routes.llm import resolve_run_model

    c, db, org = client
    monkeypatch.setenv("PENTRA_LOCAL_MODELS", "1")
    assert LOCAL_MODEL in [m["model_id"] for m in c.get("/v1/llm/models").json()]
    r = c.put("/v1/llm/config", json={"provider": "ollama", "model_id": LOCAL_MODEL})
    assert r.status_code == 200, r.text
    assert r.json()["has_key"] is False
    resolve_run_model(db, org, None)  # keyless local model is allowed
    with pytest.raises(Exception):
        resolve_run_model(db, org, "openrouter/openai/gpt-4o")  # paid model still refused

    monkeypatch.setenv("PENTRA_LOCAL_MODELS", "0")
    with pytest.raises(Exception):
        resolve_run_model(db, org, None)  # turning the switch off blocks it again


def test_local_model_needs_ollama_provider(client, monkeypatch):
    c, db, org = client
    monkeypatch.setenv("PENTRA_LOCAL_MODELS", "1")
    r = c.put("/v1/llm/config", json={"provider": "openrouter", "model_id": LOCAL_MODEL})
    assert r.status_code == 422
