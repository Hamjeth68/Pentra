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

import asyncio
import json
from typing import Any

# Shared request/scope types live in the engine contract; re-exported here so
# existing imports from engine.adapter keep working.
from engine.contract import (  # noqa: F401  # pylint: disable=unused-import
    DEFAULT_IMAGE,
    EventSink,
    ScanRequest,
    ScopeViolation,
    StatusSink,
    assert_in_scope,
)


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
    assert_in_scope(req)  # before importing or starting anything

    from strix.core.runner import run_strix_scan  # lazy import

    _relax_tool_schemas_for_strict_providers()

    scan_config = build_scan_config(req)

    report_state = _open_report_state(req.scan_id, scan_config)
    result: Any = None
    end_status = "stopped"
    try:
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
    except asyncio.CancelledError:
        end_status = "interrupted"
        raise
    except BaseException:
        end_status = "failed"
        raise
    finally:
        _close_report_state(report_state, end_status)
    return _summarize(req.scan_id, result)


def _open_report_state(scan_id: str, scan_config: dict[str, Any]) -> Any:
    """Install the engine's per-scan ReportState, as strix/interface/cli.py does.

    Without it the engine silently drops everything it reports: findings
    (create_vulnerability_report), the final report (finish_scan), token/cost
    accounting, and — critically — the max_budget_usd cap, whose hook reads the
    running cost from this state and does nothing when it is absent.

    The engine keeps this state in a process-global, so two scans in one
    process would mix findings and spend across tenants. Refuse rather than
    share; the RQ worker runs one job per process.
    """
    from strix.report.state import ReportState, get_global_report_state, set_global_report_state

    if get_global_report_state() is not None:
        raise RuntimeError(
            "another scan's report state is active in this process; "
            "run one scan per process so findings and spend cannot cross scans"
        )
    report_state = ReportState(scan_id)
    report_state.hydrate_from_run_dir()
    report_state.set_scan_config(scan_config)
    report_state.save_run_data()
    set_global_report_state(report_state)
    return report_state


def _close_report_state(report_state: Any, status: str) -> None:
    """Flush run.json (usage, status) and release the process-global state.

    A run that called finish_scan is already 'completed'; save_run_data never
    downgrades that, so status only lands on runs that ended another way. Runs
    on cancel too, so the worker can still bill a cancelled run's usage.
    """
    from strix.report.state import get_global_report_state, set_global_report_state

    try:
        report_state.save_run_data(status=status)
    finally:
        if get_global_report_state() is report_state:
            set_global_report_state(None)


def _default_max_turns() -> int:
    from strix.core.runner import DEFAULT_MAX_TURNS  # lazy import

    return DEFAULT_MAX_TURNS


def _relax_tool_schemas_for_strict_providers() -> None:
    """Make the engine's tool JSON-schemas survive strict providers (e.g. Groq).

    Some engine tools declare ``"required": []`` with ``"properties": {}``. The
    agents-SDK serializer drops the empty ``properties`` but keeps the empty
    ``required``, and strict validators (Groq / OpenAI function-calling) then
    reject the tool: "'required' present but 'properties' is missing". An empty
    ``required`` constrains nothing, so we drop it (recursively) from every
    registered tool's schema. Idempotent and safe for lenient providers too.

    This lives in the adapter — the single strix seam — so a future engine
    version that fixes its own schemas simply makes this a no-op.
    """
    try:
        from strix.agents import factory
    except Exception:  # noqa: BLE001 — never let a compat shim break a scan
        return

    def _strip_empty_required(node: Any) -> None:
        if isinstance(node, dict):
            if isinstance(node.get("required"), list) and not node["required"]:
                node.pop("required", None)
            for value in node.values():
                _strip_empty_required(value)
        elif isinstance(node, list):
            for item in node:
                _strip_empty_required(item)

    seen: set[int] = set()
    tool_groups = [
        getattr(factory, "_BASE_TOOLS", ()),
        getattr(factory, "_EXTRA_TOOLS", ()),
    ]
    try:
        tool_groups.append(factory.registered_agent_tools())
    except Exception:  # noqa: BLE001
        pass
    for group in tool_groups:
        for tool in group or ():
            schema = getattr(tool, "params_json_schema", None)
            if isinstance(schema, dict) and id(schema) not in seen:
                seen.add(id(schema))
                _strip_empty_required(schema)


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


def collect_report_path(scan_id: str) -> str | None:
    """Path of the engine's final markdown report, if finish_scan wrote one."""
    from strix.core.paths import run_dir_for

    path = run_dir_for(scan_id) / "penetration_test_report.md"
    return str(path) if path.is_file() else None


def _summarize(scan_id: str, result: Any) -> dict[str, Any]:
    return {
        "scan_id": scan_id,
        "completed": result is not None,
        "findings": collect_findings(scan_id),
        "usage": collect_usage(scan_id),
        "report_path": collect_report_path(scan_id),
    }
