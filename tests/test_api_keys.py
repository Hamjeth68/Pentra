"""Platform API keys: mint once, list metadata only, revoke, and role guards."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from control_plane.auth import generate_api_key
from control_plane.db import get_db
from control_plane.main import app
from control_plane.models import ApiKey, Base, Org


@pytest.fixture()
def env(monkeypatch):
    monkeypatch.delenv("PENTRA_DEV_AUTH", raising=False)   # exercise real key auth
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    org, other = Org(name="org"), Org(name="other")
    db.add_all([org, other])
    db.commit()

    def key_for(o, role):
        plain, h = generate_api_key()
        rec = ApiKey(org_id=o.id, hash=h, scopes={"role": role, "name": f"{role} key"})
        db.add(rec)
        db.commit()
        return plain, rec

    app.dependency_overrides[get_db] = lambda: db
    with patch("control_plane.main.init_db"), TestClient(app) as c:
        yield c, db, org, other, key_for
    app.dependency_overrides.clear()
    db.close()


def H(key):
    return {"Authorization": f"Bearer {key}"}


def test_create_returns_plaintext_once_and_new_key_works(env):
    c, db, org, _, key_for = env
    admin, _ = key_for(org, "admin")
    r = c.post("/v1/api-keys", json={"name": "CI", "role": "member"}, headers=H(admin))
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["key"].startswith("pk_") and created["prefix"] == created["key"][:8] + "…"
    stored = db.get(ApiKey, created["id"])
    assert created["key"] not in str(stored.scopes) and stored.hash != created["key"]

    listed = c.get("/v1/api-keys", headers=H(admin)).json()
    assert {k["name"] for k in listed} == {"admin key", "CI"}
    assert all("key" not in k for k in listed)
    # The new key authenticates.
    assert c.get("/v1/runs", headers=H(created["key"])).status_code == 200


def test_revoke_blocks_further_use(env):
    c, _, org, _, key_for = env
    admin, _ = key_for(org, "admin")
    new = c.post("/v1/api-keys", json={"name": "tmp"}, headers=H(admin)).json()
    assert c.delete(f"/v1/api-keys/{new['id']}", headers=H(admin)).status_code == 204
    assert c.get("/v1/runs", headers=H(new["key"])).status_code == 401


def test_cannot_revoke_own_key_or_other_orgs_key(env):
    c, _, org, other, key_for = env
    admin, admin_rec = key_for(org, "admin")
    _, foreign = key_for(other, "admin")
    assert c.delete(f"/v1/api-keys/{admin_rec.id}", headers=H(admin)).status_code == 409
    assert c.delete(f"/v1/api-keys/{foreign.id}", headers=H(admin)).status_code == 404


def test_role_guards(env):
    c, _, org, _, key_for = env
    member, _ = key_for(org, "member")
    admin, _ = key_for(org, "admin")
    assert c.get("/v1/api-keys", headers=H(member)).status_code == 403
    assert c.post("/v1/api-keys", json={"name": "x", "role": "owner"}, headers=H(admin)).status_code == 403
    assert c.post("/v1/api-keys", json={"name": "x", "role": "admin"}, headers=H(admin)).status_code == 201
