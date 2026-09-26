"""
Engine adapter — the ONLY module in the SaaS that imports Pentra.

Everything about driving the Apache-licensed engine lives behind this seam so
that upstream refactors break exactly one file. The control plane and workers
call `run_scan(...)` and never import `pentra.*` directly.

Signature verified against strix.core.runner.run_strix_scan on 2026-09-25:
    run_strix_scan(*, scan_config: dict, scan_id: str | None, image: str,
                   local_sources=None, extra_files=None, coordinator=None,
                   interactive=False, max_turns=..., max_budget_usd=None,
                   model=None, cleanup_on_exit=True, event_sink=None,
                   root_instructions_override=None, extra_system_prompt_context=None,
                   status_sink=None, mcp_connection_requests=None,
                   mcp_status_sink=None) -> RunResultBase | None
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable

# Default sandbox image, from strix/config/settings.py (STRIX_IMAGE). Pin it.
DEFAULT_IMAGE = os.environ.get("STRIX_IMAGE", "ghcr.io/usestrix/strix-sandbox:1.3.0")


@dataclass
class ScanRequest:
    """A tenant's scan request, normalized before it touches the engine."""

    scan_id: str
    targets: list[str]                       # e.g. ["./repo", "https://app.example.com"]
    instruction: str = ""
    scan_mode: str = "deep"                  # see strix/skills/scan_modes/
    model: str | None = None                 # BYOK model id, e.g. "openrouter/z-ai/glm-5.3"
    max_turns: int | None = None
    max_budget_usd: float | None = None      # hard cost cap — ALWAYS set this in prod
    image: str = DEFAULT_IMAGE
    local_sources: list[dict[str, Any]] = field(default_factory=list)


# (event_type, payload) — matches pentra StreamEventSink = Callable[[str, Any], None]
EventSink = Callable[[str, Any], None]
# phase string — matches pentra StatusSink
StatusSink = Callable[[str], None]


def build_targets_info(targets: list[str]) -> list[dict[str, Any]]:
    """Build the engine's targets_info list using Pentra's own type inference.

    Reuses strix.interface.scan_setup.infer_target_type so we never drift from
    how the engine classifies a target (local_code / api_spec / url / ...).
    Shape per element: {"type", "details", "original"} (verified in scan_setup).
    """
    from strix.interface.utils import assign_workspace_subdirs, dedupe_local_targets, infer_target_type

    out: list[dict[str, Any]] = []
    for t in targets:
        target_type, target_dict = infer_target_type(t)
        out.append({"type": target_type, "details": target_dict, "original": t})
    out = dedupe_local_targets(out)
    assign_workspace_subdirs(out)
    return out


def build_scan_config(req: ScanRequest) -> dict[str, Any]:
    """Assemble the scan_config dict the engine expects.

    Mirrors strix/interface/cli.py's scan_config construction. Keep this in sync
    with that file when you bump the pinned Pentra version.
    """
    from strix.interface.utils import collect_local_sources

    targets_info = build_targets_info(req.targets)
    if not req.local_sources:
        req.local_sources = collect_local_sources(targets_info)
    return {
        "scan_id": req.scan_id,
        "targets": targets_info,
        "user_instructions": req.instruction,
        "run_name": req.scan_id,
        "diff_scope": {"active": False},
        "scan_mode": req.scan_mode,
        "non_interactive": True,
        "local_sources": req.local_sources,
        "workspace_files": [],
        "scope_mode": "auto",
        "diff_base": None,
        "resume_instruction": "",
    }


async def run_scan(
    req: ScanRequest,
    *,
    event_sink: EventSink | None = None,
    status_sink: StatusSink | None = None,
) -> dict[str, Any]:
    """Drive one scan to completion inside whatever sandbox backend is registered.

    Set STRIX_RUNTIME_BACKEND (and register your tenant-isolated backend at
    import time — see worker/backend.py) BEFORE calling this. BYOK creds are
    read by the engine from the process env (STRIX_LLM / LLM_API_KEY), so inject
    them per-run in the worker, never in the control plane.

    Returns a plain dict summary so nothing pentra-typed escapes this module.
    """
    from strix.core.runner import run_strix_scan  # lazy import

    scan_config = build_scan_config(req)

    result = await run_strix_scan(
        scan_config=scan_config,
        scan_id=req.scan_id,
        image=req.image,
        local_sources=req.local_sources or None,
        interactive=False,
        model=req.model,
        max_turns=req.max_turns if req.max_turns is not None else _default_max_turns(),
        max_budget_usd=req.max_budget_usd,
        cleanup_on_exit=True,
        event_sink=event_sink,
        status_sink=status_sink,
    )
    return _summarize(req.scan_id, result)


def _default_max_turns() -> int:
    from strix.core.runner import DEFAULT_MAX_TURNS  # lazy import

    return DEFAULT_MAX_TURNS


def collect_findings(scan_id: str) -> list[dict[str, Any]]:
    """Read the engine's structured findings for a completed run.

    The engine persists to run_dir (strix.core.paths.run_dir_for). Prefer the
    SARIF writer output over scraping logs:
        strix/report/sarif.py, writer.py, dedupe.py
    Wire this to load that run's SARIF and normalize into your findings rows.
    """
    from strix.core.paths import run_dir_for

    path = run_dir_for(scan_id) / "vulnerabilities.json"
    if not path.is_file():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError(f"{path} must contain a JSON array")
    findings: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        cwe = item.get("cwe") or item.get("cwe_id")
        if isinstance(cwe, list):
            cwe = ",".join(str(value) for value in cwe)
        findings.append(
            {
                "severity": str(item.get("severity", "info")).lower(),
                "cwe": str(cwe) if cwe else None,
                "owasp": item.get("owasp") or item.get("owasp_category"),
                "title": str(item.get("title") or "Untitled finding"),
                "poc_ref": item.get("poc") or item.get("poc_script_code"),
                "dedupe_key": item.get("dedupe_key") or item.get("id"),
            }
        )
    return findings


def collect_usage(scan_id: str) -> dict[str, Any]:
    """Read token/cost accounting for a run (feeds billing).

    Source of truth: strix/report/usage.py + pricing.py. Return
    {tokens_in, tokens_out, cost_cents, model}.
    """
    from strix.core.paths import run_dir_for

    path = run_dir_for(scan_id) / "run.json"
    if not path.is_file():
        return {"tokens_in": 0, "tokens_out": 0, "cost_cents": 0, "model": None}
    record = json.loads(path.read_text(encoding="utf-8"))
    usage = record.get("llm_usage") if isinstance(record, dict) else {}
    if not isinstance(usage, dict):
        usage = {}
    agents = usage.get("agents") if isinstance(usage.get("agents"), list) else []
    models = [a.get("model") for a in agents if isinstance(a, dict) and a.get("model")]
    return {
        "tokens_in": int(usage.get("input_tokens") or 0),
        "tokens_out": int(usage.get("output_tokens") or 0),
        "cost_cents": round(float(usage.get("cost") or 0) * 100),
        "model": models[0] if models else None,
    }


def _summarize(scan_id: str, result: Any) -> dict[str, Any]:
    return {
        "scan_id": scan_id,
        "completed": result is not None,
        "findings": collect_findings(scan_id),
        "usage": collect_usage(scan_id),
    }
