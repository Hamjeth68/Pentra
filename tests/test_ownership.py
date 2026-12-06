"""SSRF controls on the target ownership challenge (control_plane.ownership)."""

from __future__ import annotations

import socket

import httpx
import pytest

from control_plane import ownership
from control_plane.ownership import OwnershipCheckError, verify_http_ownership
from conftest import as_principal

TOKEN = "pentra-verify-abc"


def _dns(monkeypatch, *addrs):
    def fake(host, port, *a, **k):
        return [(socket.AF_INET6 if ":" in a_ else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a_, 0))
                for a_ in addrs]
    monkeypatch.setattr(ownership.socket, "getaddrinfo", fake)


@pytest.mark.parametrize("addr", [
    "127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.1", "169.254.169.254",
    "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1",
    # IPv6 forms that embed/translate IPv4 (NAT64, IPv4-compatible, translated, 6to4, Teredo)
    "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1", "::7f00:1", "::ffff:0:a9fe:a9fe",
    "2002:a9fe:a9fe::1", "2001:0:4136:e378::1", "fec0::1",
])
def test_non_public_addresses_are_refused_before_any_request(monkeypatch, addr):
    _dns(monkeypatch, addr)
    transport = httpx.MockTransport(lambda r: pytest.fail("must not send a request"))
    with pytest.raises(OwnershipCheckError, match="private, loopback or reserved"):
        verify_http_ownership("https://victim.example", TOKEN, transport=transport)


def test_mixed_public_and_private_resolution_is_refused(monkeypatch):
    _dns(monkeypatch, "93.184.216.34", "10.0.0.1")
    with pytest.raises(OwnershipCheckError):
        verify_http_ownership("https://victim.example", TOKEN,
                              transport=httpx.MockTransport(lambda r: pytest.fail("no request")))


@pytest.mark.parametrize("value", [
    "ftp://example.com", "https://user:pw@example.com", "file:///etc/passwd", "https://",
    "https://victim.com\\x.mine.com", "https://victim.com\\@mine.com", "https://vic tim.com",
    "https://victim.com%0a.mine.com", "https://example.com:22", "https://example.com:6379",
    "https://localhost", "https://-bad-.example.com",
])
def test_invalid_urls_are_refused(monkeypatch, value):
    _dns(monkeypatch, "93.184.216.34")
    with pytest.raises(OwnershipCheckError):
        verify_http_ownership(value, TOKEN, transport=httpx.MockTransport(lambda r: pytest.fail("no request")))


def test_connects_to_validated_ip_with_host_header(monkeypatch):
    _dns(monkeypatch, "93.184.216.34")
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, text=f"token: {TOKEN}")

    assert verify_http_ownership("https://app.example.com", TOKEN, transport=httpx.MockTransport(handler))
    req = seen[0]
    assert req.url.host == "93.184.216.34"          # pinned to the checked IP
    assert req.url.path == ownership.WELL_KNOWN_PATH
    assert req.headers["host"] == "app.example.com"
    assert req.extensions.get("sni_hostname") == "app.example.com"


def test_public_ipv6_and_allowed_port_are_accepted(monkeypatch):
    _dns(monkeypatch, "2606:2800:220:1:248:1893:25c8:1946")
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, text=TOKEN)

    assert verify_http_ownership("https://app.example.com:8443", TOKEN, transport=httpx.MockTransport(handler))
    assert seen[0].url.port == 8443
    assert seen[0].headers["host"] == "app.example.com:8443"


def test_redirects_are_not_followed(monkeypatch):
    _dns(monkeypatch, "93.184.216.34")
    calls = []

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    assert verify_http_ownership("https://app.example.com", TOKEN, transport=httpx.MockTransport(handler)) is False
    assert all("169.254" not in c for c in calls)
    assert len(calls) == 2  # one https, one http attempt; no redirect hop


def test_wrong_token_or_status_fails(monkeypatch):
    _dns(monkeypatch, "93.184.216.34")
    t = httpx.MockTransport(lambda r: httpx.Response(200, text="something else"))
    assert verify_http_ownership("https://app.example.com", TOKEN, transport=t) is False
    t = httpx.MockTransport(lambda r: httpx.Response(404, text=TOKEN))
    assert verify_http_ownership("https://app.example.com", TOKEN, transport=t) is False


def test_non_web_targets_are_rejected_by_the_endpoint(monkeypatch):
    """Repo/network targets must not reach the HTTP fetcher at all."""
    from unittest.mock import patch

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from control_plane.db import get_db
    from control_plane.main import app
    from control_plane.models import Base, Org, Target
    from control_plane.routes.runs import current_org
    from control_plane.auth import authenticate

    for flag in ("PENTRA_DEV_AUTH", "AUTO_VERIFY_TARGETS"):
        monkeypatch.delenv(flag, raising=False)
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    org = Org(name="o")
    db.add(org)
    db.flush()
    target = Target(org_id=org.id, kind="network", asset_type="network", value="10.0.0.0/24",
                    scope_json={"verification_token": TOKEN})
    db.add(target)
    db.commit()

    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[authenticate] = as_principal(org)
    app.dependency_overrides[current_org] = as_principal(org)
    try:
        with patch("control_plane.main.init_db"), \
             patch("control_plane.routes.targets.verify_http_ownership",
                   side_effect=AssertionError("fetcher must not run")), \
             TestClient(app) as c:
            resp = c.post(f"/v1/targets/{target.id}/verify")
    finally:
        app.dependency_overrides.clear()
    assert resp.status_code == 422
    assert "not available for 'network'" in resp.json()["detail"]
