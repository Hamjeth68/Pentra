from __future__ import annotations

import asyncio
import json

import pytest

from engine import adapter


def test_collect_artifacts(tmp_path, monkeypatch):
    run_dir = tmp_path / "strix_runs" / "run-1"
    run_dir.mkdir(parents=True)
    (run_dir / "vulnerabilities.json").write_text(
        json.dumps([{"id": "vuln-1", "title": "SQL injection", "severity": "HIGH"}])
    )
    (run_dir / "run.json").write_text(
        json.dumps(
            {
                "llm_usage": {
                    "input_tokens": 120,
                    "output_tokens": 30,
                    "cost": 0.125,
                    "agents": [{"model": "provider/model"}],
                }
            }
        )
    )
    monkeypatch.chdir(tmp_path)

    assert adapter.collect_findings("run-1") == [
        {
            "severity": "high",
            "cwe": None,
            "owasp": None,
            "title": "SQL injection",
            "poc_ref": None,
            "dedupe_key": "vuln-1",
        }
    ]
    assert adapter.collect_usage("run-1") == {
        "tokens_in": 120,
        "tokens_out": 30,
        "cost_cents": 12,
        "model": "provider/model",
    }


# --- report-state wiring -----------------------------------------------------
# These drive run_scan with the engine's real ReportState and a fake engine run
# that reports through the global state the same way strix's tools do.


@pytest.fixture
def engine_env(tmp_path, monkeypatch):
    from strix.report.state import set_global_report_state

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("STRIX_LLM", "provider/model")
    monkeypatch.setenv("STRIX_TELEMETRY_DISABLED", "true")
    monkeypatch.setattr(adapter, "_relax_tool_schemas_for_strict_providers", lambda: None)
    monkeypatch.setattr(
        adapter,
        "build_scan_config",
        lambda req: {"scan_id": req.scan_id, "run_name": req.scan_id, "targets": []},
    )
    set_global_report_state(None)
    yield tmp_path
    set_global_report_state(None)


def _req(scan_id="run-wired"):
    return adapter.ScanRequest(scan_id=scan_id, targets=["./app"], scope_allowlist=["./app"])


def test_run_scan_persists_findings_report_and_usage(engine_env, monkeypatch):
    from agents.usage import Usage
    from strix.report.state import get_global_report_state

    async def fake_engine(**kwargs):
        state = get_global_report_state()
        assert state is not None, "engine must see an installed report state"
        state.record_sdk_usage(
            agent_id="root",
            agent_name="Root Agent",
            model="provider/model",
            usage=Usage(requests=1, input_tokens=100, output_tokens=20, total_tokens=120),
        )
        state.record_observed_llm_cost(0.5)
        state.add_vulnerability_report(title="IDOR on /cases", severity="HIGH", cwe="CWE-639")
        state.update_scan_final_fields("summary", "method", "analysis", "recs")
        return object()

    monkeypatch.setattr("strix.core.runner.run_strix_scan", fake_engine)

    summary = asyncio.run(adapter.run_scan(_req()))

    assert summary["completed"] is True
    assert [(f["severity"], f["title"], f["cwe"]) for f in summary["findings"]] == [
        ("high", "IDOR on /cases", "CWE-639")
    ]
    assert summary["usage"] == {
        "tokens_in": 100,
        "tokens_out": 20,
        "cost_cents": 50,
        "model": "provider/model",
    }
    assert summary["report_path"] is not None
    assert "summary" in open(summary["report_path"], encoding="utf-8").read()
    run = json.loads((engine_env / "strix_runs" / "run-wired" / "run.json").read_text())
    assert run["status"] == "completed"
    assert get_global_report_state() is None


def test_run_scan_failure_records_usage_and_releases_state(engine_env, monkeypatch):
    from agents.usage import Usage
    from strix.report.state import get_global_report_state

    async def failing_engine(**kwargs):
        get_global_report_state().record_sdk_usage(
            agent_id="root",
            model="provider/model",
            usage=Usage(requests=1, input_tokens=7, output_tokens=3, total_tokens=10),
        )
        raise RuntimeError("sandbox died")

    monkeypatch.setattr("strix.core.runner.run_strix_scan", failing_engine)

    with pytest.raises(RuntimeError, match="sandbox died"):
        asyncio.run(adapter.run_scan(_req("run-failed")))

    run = json.loads((engine_env / "strix_runs" / "run-failed" / "run.json").read_text())
    assert run["status"] == "failed"
    assert adapter.collect_usage("run-failed")["tokens_in"] == 7  # still billable
    assert get_global_report_state() is None


def test_run_scan_refuses_when_another_scan_state_is_active(engine_env, monkeypatch):
    from strix.report.state import ReportState, set_global_report_state

    async def must_not_run(**kwargs):
        pytest.fail("engine must not start while another scan owns the report state")

    monkeypatch.setattr("strix.core.runner.run_strix_scan", must_not_run)
    other = ReportState("other-tenant-scan")
    set_global_report_state(other)

    with pytest.raises(RuntimeError, match="another scan"):
        asyncio.run(adapter.run_scan(_req("run-blocked")))

    from strix.report.state import get_global_report_state

    assert get_global_report_state() is other  # the other scan's state is left untouched
