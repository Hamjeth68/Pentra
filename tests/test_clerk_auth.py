"""Dashboard auth: Clerk session tokens verified by the control plane."""

from __future__ import annotations

import time
from unittest.mock import patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from control_plane import clerk_auth
from control_plane.db import get_db
from control_plane.main import app
from control_plane.models import Base, Membership, Org, Role

ISSUER = "https://clerk.example.test"
ORIGIN = "https://app.example.test"
_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _token(sub="user_alice", key=_KEY, **overrides):
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": sub, "azp": ORIGIN, "iat": now, "nbf": now - 1,
              "exp": now + 60, "sid": "sess_1", "v": 2}
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


@pytest.fixture()
def env(monkeypatch):
    monkeypatch.delenv("PENTRA_DEV_AUTH", raising=False)
    monkeypatch.setenv("CLERK_ISSUER", ISSUER)
    monkeypatch.setenv("CLERK_AUTHORIZED_PARTIES", ORIGIN)
    monkeypatch.setattr(clerk_auth, "_signing_key", lambda token: _KEY.public_key())

    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)()
    org_a, org_b = Org(name="A"), Org(name="B")
    db.add_all([org_a, org_b])
    db.flush()
    db.add_all([
        Membership(org_id=org_a.id, subject="user_alice", role=Role.member),
        Membership(org_id=org_a.id, subject="user_vic", role=Role.viewer),
        Membership(org_id=org_a.id, subject="user_multi", role=Role.member),
        Membership(org_id=org_b.id, subject="user_multi", role=Role.admin),
    ])
    db.commit()
    app.dependency_overrides[get_db] = lambda: db
    with patch("control_plane.main.init_db"), TestClient(app) as c:
        yield c, org_a, org_b
    app.dependency_overrides.clear()


def _get(c, token, **headers):
    return c.get("/v1/runs", headers={"Authorization": f"Bearer {token}", **headers})


def test_valid_member_token_is_accepted(env):
    c, *_ = env
    assert _get(c, _token()).status_code == 200


@pytest.mark.parametrize("token_kwargs, why", [
    ({"key": _OTHER_KEY}, "bad signature"),
    ({"iss": "https://evil.example"}, "wrong issuer"),
    ({"exp": int(time.time()) - 60}, "expired"),
    ({"nbf": int(time.time()) + 600}, "not yet valid"),
    ({"azp": "https://evil.example"}, "wrong authorized party"),
    ({"azp": None}, "missing azp while parties are configured"),
    ({"sts": "pending"}, "pending session"),
])
def test_invalid_tokens_are_rejected(env, token_kwargs, why):
    c, *_ = env
    assert _get(c, _token(**token_kwargs)).status_code == 401, why


def _b64(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_hs256_token_hmac_keyed_with_public_key_is_rejected(env):
    """Algorithm confusion: an HS256 token whose HMAC key is the RSA public key PEM."""
    import hashlib
    import hmac
    import json

    from cryptography.hazmat.primitives import serialization

    c, *_ = env
    pem = _KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    now = int(time.time())
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k1"}).encode())
    payload = _b64(json.dumps({"iss": ISSUER, "sub": "user_alice", "iat": now,
                               "exp": now + 60, "azp": ORIGIN}).encode())
    sig = _b64(hmac.new(pem, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    assert _get(c, f"{header}.{payload}.{sig}").status_code == 401


def test_alg_none_is_rejected(env):
    import json

    c, *_ = env
    now = int(time.time())
    header = _b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
    payload = _b64(json.dumps({"iss": ISSUER, "sub": "user_alice", "iat": now,
                               "exp": now + 60, "azp": ORIGIN}).encode())
    assert _get(c, f"{header}.{payload}.").status_code == 401


def test_valid_token_without_membership_is_forbidden(env):
    c, *_ = env
    assert _get(c, _token(sub="user_stranger")).status_code == 403


def test_spoofed_user_header_is_ignored(env):
    """A valid non-member token plus a forged user header gets no access."""
    c, *_ = env
    resp = _get(c, _token(sub="user_stranger"), **{"x-pentra-user-id": "user_alice"})
    assert resp.status_code == 403
    resp = c.get("/v1/runs", headers={"x-pentra-user-id": "user_alice"})
    assert resp.status_code == 401


def test_missing_authorized_parties_fails_closed(env, monkeypatch):
    c, *_ = env
    monkeypatch.delenv("CLERK_AUTHORIZED_PARTIES")
    assert _get(c, _token()).status_code == 401


def test_jwks_path_selects_key_by_kid(monkeypatch):
    """Exercise the real _signing_key path with a JWKS served from memory."""
    import json

    from jwt.algorithms import RSAAlgorithm

    monkeypatch.setenv("CLERK_ISSUER", ISSUER)
    monkeypatch.setenv("CLERK_AUTHORIZED_PARTIES", ORIGIN)
    monkeypatch.delenv("CLERK_JWKS_URL", raising=False)
    jwk = json.loads(RSAAlgorithm.to_jwk(_KEY.public_key()))
    jwk.update({"kid": "k1", "use": "sig", "alg": "RS256"})
    fetched = []

    def fake_fetch(self):
        fetched.append(self.uri)
        return {"keys": [jwk]}

    clerk_auth._jwks_client.cache_clear()
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", fake_fetch)
    try:
        assert clerk_auth.verify_session_token(_token())["sub"] == "user_alice"
        assert fetched[0] == f"{ISSUER}/.well-known/jwks.json"
        bad_kid = jwt.encode({"iss": ISSUER, "sub": "u", "iat": int(time.time()),
                              "exp": int(time.time()) + 60, "azp": ORIGIN},
                             _OTHER_KEY, algorithm="RS256", headers={"kid": "unknown"})
        with pytest.raises(clerk_auth.ClerkAuthError):
            clerk_auth.verify_session_token(bad_kid)
    finally:
        clerk_auth._jwks_client.cache_clear()


def test_role_comes_from_membership(env):
    c, *_ = env
    body = {"targets": ["https://app.example.test"]}
    resp = c.post("/v1/runs", json=body, headers={"Authorization": f"Bearer {_token(sub='user_vic')}"})
    assert resp.status_code == 403
    assert "requires role 'member'" in resp.json()["detail"]


def test_multi_org_user_must_select_one_of_their_orgs(env):
    c, org_a, org_b = env
    tok = _token(sub="user_multi")
    assert _get(c, tok).status_code == 409
    assert _get(c, tok, **{"X-Pentra-Org": org_b.id}).status_code == 200
    assert _get(c, _token(), **{"X-Pentra-Org": org_b.id}).status_code == 403  # alice not in B


def test_clerk_disabled_rejects_jwts(env, monkeypatch):
    c, *_ = env
    monkeypatch.delenv("CLERK_ISSUER")
    assert _get(c, _token()).status_code == 401


def test_api_keys_still_work_alongside_clerk(env):
    from control_plane.auth import generate_api_key
    from control_plane.models import ApiKey

    c, org_a, _ = env
    db = app.dependency_overrides[get_db]()
    plaintext, key_hash = generate_api_key()
    db.add(ApiKey(org_id=org_a.id, hash=key_hash, scopes={"role": "viewer"}))
    db.commit()
    assert _get(c, plaintext).status_code == 200
