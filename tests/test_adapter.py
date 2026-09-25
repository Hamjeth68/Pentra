from __future__ import annotations

import json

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
