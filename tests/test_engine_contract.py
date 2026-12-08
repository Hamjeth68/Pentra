from __future__ import annotations

import asyncio

import pytest

from engine import contract
from engine.contract import (
    CandidateFinding,
    ScanRequest,
    ScanResult,
    ScopeViolation,
    get_engine,
    register_engine,
    run_engine,
    run_scan,
)


class FakeEngine:
    name = "fake"

    def __init__(self, result_scan_id: str | None = None):
        self.calls: list[ScanRequest] = []
        self._result_scan_id = result_scan_id

    async def run(self, req, *, event_sink=None, status_sink=None):
        self.calls.append(req)
        return ScanResult.from_summary(
            self.name,
            {
                "scan_id": self._result_scan_id or req.scan_id,
                "completed": True,
                "findings": [{"title": "SQLi", "severity": "HIGH", "cwe": "CWE-89"}],
                "usage": {"tokens_in": 10, "tokens_out": 5, "cost_cents": 3, "model": "m"},
            },
        )


def _req(**kw) -> ScanRequest:
    base = dict(scan_id="s1", targets=["https://a.test"], scope_allowlist=["https://a.test"])
    base.update(kw)
    return ScanRequest(**base)


def test_adapter_reexports_contract_types():
    from engine import adapter

    assert adapter.ScanRequest is ScanRequest
    assert adapter.ScopeViolation is ScopeViolation


def test_scope_is_checked_before_the_engine_starts():
    engine = FakeEngine()
    with pytest.raises(ScopeViolation):
        asyncio.run(run_engine(_req(targets=["https://evil.test"]), engine=engine))
    with pytest.raises(ScopeViolation):
        asyncio.run(run_engine(_req(scope_allowlist=[]), engine=engine))
    assert engine.calls == []


def test_result_for_another_scan_is_rejected():
    with pytest.raises(ValueError, match="different scan"):
        asyncio.run(run_engine(_req(), engine=FakeEngine(result_scan_id="other")))


def test_non_scanresult_is_rejected():
    class Bad:
        name = "bad"

        async def run(self, req, *, event_sink=None, status_sink=None):
            return {"scan_id": req.scan_id}

    with pytest.raises(TypeError):
        asyncio.run(run_engine(_req(), engine=Bad()))


def test_findings_are_normalized():
    f = CandidateFinding.from_dict({"title": "", "severity": "BOGUS", "cwe": "", "poc_ref": 7})
    assert f == CandidateFinding(title="Untitled finding", severity="info", cwe=None, poc_ref="7")


def test_get_engine_selects_registered_engine_by_env(monkeypatch):
    register_engine("fake", FakeEngine)
    monkeypatch.setenv("PENTRA_ENGINE", "fake")
    assert get_engine().name == "fake"
    with pytest.raises(ValueError, match="unknown scan engine"):
        get_engine("nope")


def test_run_scan_returns_worker_summary_shape(monkeypatch):
    register_engine("fake", FakeEngine)
    monkeypatch.setenv("PENTRA_ENGINE", "fake")
    summary = asyncio.run(run_scan(_req()))
    assert summary["engine"] == "fake"
    assert summary["findings"] == [
        {"title": "SQLi", "severity": "high", "cwe": "CWE-89", "owasp": None, "poc_ref": None, "dedupe_key": None}
    ]
    assert summary["usage"] == {"tokens_in": 10, "tokens_out": 5, "cost_cents": 3, "model": "m"}


def test_contract_does_not_import_strix():
    import inspect

    source = inspect.getsource(contract)
    assert "import strix" not in source
    assert "from strix" not in source
