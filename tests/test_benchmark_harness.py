from __future__ import annotations

import asyncio
import json

import pytest

from benchmarks.harness import (
    SuiteError,
    compare,
    load_suite,
    normalize_cwe,
    run_suite,
    score,
    summarize,
)
from engine.contract import ScanResult


def _write(tmp_path, suite) -> str:
    path = tmp_path / "suite.json"
    path.write_text(json.dumps(suite))
    return str(path)


def _suite(**over):
    base = {
        "name": "t",
        "authorized_hosts": ["localhost"],
        "cases": [
            {"id": "flag", "target": "http://localhost:8001", "expected_flag": "FLAG{abc}"},
            {"id": "cwe", "target": "http://localhost:8002", "expected_cwes": ["89"]},
            {"id": "boom", "target": "http://localhost:8003", "expected_cwes": ["CWE-79"]},
        ],
    }
    base.update(over)
    return base


def _result(scan_id, findings, report_path=None):
    return ScanResult.from_summary(
        "fake",
        {
            "scan_id": scan_id,
            "completed": True,
            "findings": findings,
            "usage": {"tokens_in": 100, "tokens_out": 10, "cost_cents": 7},
            "report_path": report_path,
        },
    )


def test_normalize_cwe():
    assert normalize_cwe("89") == normalize_cwe("cwe-89") == normalize_cwe("CWE89") == "CWE-89"


@pytest.mark.parametrize(
    "case, msg",
    [
        ({"id": "x", "target": "http://evil.test", "expected_cwes": ["89"]}, "authorized_hosts"),
        ({"id": "x", "target": "not-a-url", "expected_cwes": ["89"]}, "URL"),
        ({"id": "x", "target": "http://localhost:1"}, "expected_flag or expected_cwes"),
    ],
)
def test_load_suite_rejects_bad_cases(tmp_path, case, msg):
    with pytest.raises(SuiteError, match=msg):
        load_suite(_write(tmp_path, _suite(cases=[case])))


def test_load_suite_requires_authorized_hosts_and_unique_ids(tmp_path):
    with pytest.raises(SuiteError, match="authorized_hosts"):
        load_suite(_write(tmp_path, _suite(authorized_hosts=[])))
    dup = _suite()["cases"][0]
    with pytest.raises(SuiteError, match="unique"):
        load_suite(_write(tmp_path, _suite(cases=[dup, dup])))


def test_example_suite_loads():
    suite = load_suite("benchmarks/suites/example.json")
    assert suite.cases


def test_score_finds_flag_in_report(tmp_path):
    suite = load_suite(_write(tmp_path, _suite()))
    report = tmp_path / "report.md"
    report.write_text("... recovered FLAG{abc} from /admin ...")
    flag_case = suite.cases[0]
    assert score(flag_case, _result("s", []), report.read_text()) == (True, "flag found")
    assert score(flag_case, _result("s", [{"title": "x", "poc_ref": "curl ... FLAG{abc}"}]))[0]
    assert score(flag_case, _result("s", [{"title": "x"}]))[0] is False


def test_run_suite_scopes_each_case_and_survives_errors(tmp_path):
    suite = load_suite(_write(tmp_path, _suite()))
    seen = []

    async def runner(req):
        seen.append(req)
        assert req.targets == req.scope_allowlist and len(req.targets) == 1
        if req.targets[0].endswith("8003"):
            raise RuntimeError("provider refused")
        if req.targets[0].endswith("8001"):
            return _result(req.scan_id, [{"title": "got FLAG{abc}"}])
        return _result(req.scan_id, [{"title": "sqli", "cwe": "CWE-89"}])

    results = asyncio.run(run_suite(suite, "fake", runner=runner))
    assert [(r.case_id, r.solved, r.error) for r in results] == [
        ("flag", True, None),
        ("cwe", True, None),
        ("boom", False, "RuntimeError"),
    ]
    assert len({r.scan_id for r in seen}) == 3

    summary = summarize(suite, "fake", results)
    assert summary["solved"] == 2 and summary["errors"] == 1
    assert summary["success_rate"] == pytest.approx(2 / 3, abs=1e-4)
    assert summary["cost_cents"] == 14


def test_compare_reports_per_case_differences(tmp_path):
    suite = load_suite(_write(tmp_path, _suite()))

    def summary(engine, solved_ids):
        async def runner(req):
            case = next(c for c in suite.cases if c.target == req.targets[0])
            flag = "FLAG{abc}" if case.id in solved_ids else "nothing"
            cwe = "CWE-89" if case.id == "cwe" and case.id in solved_ids else None
            cwe = cwe or ("CWE-79" if case.id == "boom" and case.id in solved_ids else None)
            return _result(req.scan_id, [{"title": flag, "cwe": cwe}])

        return summarize(suite, engine, asyncio.run(run_suite(suite, engine, runner=runner)))

    diff = compare(summary("strix", {"flag", "cwe"}), summary("pentra", {"flag", "boom"}))
    assert diff["both_solved"] == ["flag"]
    assert diff["only_a_solved"] == ["cwe"]
    assert diff["only_b_solved"] == ["boom"]

    with pytest.raises(SuiteError):
        compare({"suite": "a", "results": []}, {"suite": "b", "results": []})
