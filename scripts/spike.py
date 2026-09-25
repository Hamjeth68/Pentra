#!/usr/bin/env python3
"""
Phase 0 spike — prove we can drive the Strix engine as a library end to end.

This is the de-risking step from the architecture doc: no control plane, no DB,
no isolation hardening. Just: import the engine, run one scan against a target
YOU OWN, stream events, print the summary. If this works, everything else is
plumbing.

Prerequisites:
    - Docker running (the engine pulls ghcr.io/usestrix/strix-sandbox on first run)
    - strix-agent installed in this venv:  pip install strix-agent   (pin the version)
    - An LLM key:  export STRIX_LLM=openrouter/z-ai/glm-5.3
                   export LLM_API_KEY=sk-...

Run:
    python scripts/spike.py ./some-local-repo-you-own

SAFETY: only ever point this at a target you own or are explicitly authorized to
test. An autonomous offensive agent against a target you don't control is illegal.
"""

from __future__ import annotations

import asyncio
import sys
import uuid

sys.path.insert(0, ".")

from engine.adapter import ScanRequest, run_scan  # noqa: E402


def on_event(event_type: str, payload) -> None:
    # StreamEventSink = Callable[[str, Any], None]. In the real worker this
    # streams to the control plane; here we just tail it.
    preview = str(payload)
    if len(preview) > 200:
        preview = preview[:200] + "…"
    print(f"[event] {event_type}: {preview}")


def on_status(phase: str) -> None:
    print(f"[status] {phase}")


async def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python scripts/spike.py <target-you-own>")
        return 2

    target = sys.argv[1]
    req = ScanRequest(
        scan_id=f"spike-{uuid.uuid4().hex[:8]}",
        targets=[target],
        instruction="Baseline security assessment. Report validated findings only.",
        scan_mode="deep",
        max_budget_usd=2.0,   # hard cap so the spike can't run up a bill
        max_turns=40,
    )

    print(f"Starting scan {req.scan_id} against {target!r} …")
    summary = await run_scan(req, event_sink=on_event, status_sink=on_status)

    print("\n=== SUMMARY ===")
    print(f"scan_id:   {summary['scan_id']}")
    print(f"completed: {summary['completed']}")
    print(f"findings:  {len(summary['findings'])}")
    print(f"usage:     {summary['usage']}")
    print(
        "\nNote: findings/usage are 0 until you wire collect_findings/collect_usage "
        "in engine/adapter.py to the run's SARIF + report state (strix/report/)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
