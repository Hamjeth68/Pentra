"""Worker task — dequeued by RQ. This is the data plane.

Runs one scan: flips run status, injects BYOK creds into THIS process env,
drives the engine via the adapter, streams events to the control plane, writes
findings + usage, tears down. The control-plane DB is written over a narrow
channel (here: direct SQLAlchemy; in prod prefer a signed webhook so the data
plane can't touch arbitrary tables).

SECURITY: the sandbox backend (worker.backend) is what actually isolates the
untrusted agent. This process orchestrates; the agent runs inside the sandbox.
"""

from __future__ import annotations

import asyncio
import base64
import os
from datetime import datetime, timezone

from control_plane.db import SessionLocal
from control_plane.models import Finding, FindingStatus, LlmConfig, Run, RunStatus, Secret, Severity, UsageEvent
from engine.adapter import ScanRequest, run_scan
from engine.scan_ops import build_instruction_context, verify_instruction_context

# Local development uses Pentra's Docker backend. A production deployment can
# explicitly select tenant-isolated after implementing worker/backend.py.
if os.environ.get("STRIX_RUNTIME_BACKEND", "docker") == "tenant-isolated":
    from worker import backend as _backend

    _backend.register()


def _sync_provider_key_env() -> None:
    """Mirror LLM_API_KEY into the provider-specific env var litellm expects.

    litellm resolves auth by provider prefix:
      openrouter/* -> OPENROUTER_API_KEY
      anthropic/*  -> ANTHROPIC_API_KEY
      openai/*     -> OPENAI_API_KEY
    LLM_API_KEY is our internal name; we copy it so litellm picks it up
    without needing a custom router config.
    """
    api_key = os.environ.get("LLM_API_KEY", "")
    if not api_key:
        return
    model = os.environ.get("STRIX_LLM", "")
    if model.startswith("openrouter/"):
        os.environ.setdefault("OPENROUTER_API_KEY", api_key)
    elif model.startswith("anthropic/"):
        os.environ.setdefault("ANTHROPIC_API_KEY", api_key)
    elif model.startswith("openai/"):
        os.environ.setdefault("OPENAI_API_KEY", api_key)


# Sync at import time so any run that skips BYOK (no LlmConfig row) still
# has the correct provider key set from .env.
_sync_provider_key_env()


def run_scan_job(run_id: str) -> None:
    """Entry point RQ calls. Sync wrapper around the async engine drive."""
    asyncio.run(_run(run_id))


async def _run(run_id: str) -> None:
    db = SessionLocal()
    try:
        run = db.get(Run, run_id)
        if run is None:
            return
        if run.status == RunStatus.cancelled:
            return

        run.status = RunStatus.running
        run.started_at = datetime.now(timezone.utc)
        db.commit()

        # BYOK: decrypt this org's LLM key and inject into the process env the
        # engine reads. NEVER log it. (Stub: read from env for local dev.)
        configured_model = _inject_byok_creds(db, run.org_id)

        def on_event(event_type: str, payload) -> None:
            # TODO: push to control plane for the live run view (WS/SSE).
            pass

        def on_status(phase: str) -> None:
            # TODO: map engine phases -> RunStatus transitions for the UI.
            pass

        params = run.params or {}

        # Build the instruction by composing engagement-type context + depth
        # guidance + any operator-supplied instruction. For verification re-runs
        # (verify_of_run_id is set) use the targeted re-test prompt instead.
        if run.verify_of_run_id:
            # Re-test only the findings that were marked fixed on the original run.
            fixed_titles = [
                f.title
                for f in db.query(Finding).filter(
                    Finding.run_id == run.verify_of_run_id,
                    Finding.status == "fixed",
                ).all()
            ]
            instruction = verify_instruction_context(fixed_titles)
        else:
            instruction = build_instruction_context(
                engagement_type=run.engagement_type.value
                if hasattr(run.engagement_type, "value")
                else str(run.engagement_type),
                scan_mode=run.scan_mode or "deep",
                user_instruction=run.instruction or "",
            )

        req = ScanRequest(
            scan_id=run.id,
            targets=_targets_for(run),
            instruction=instruction,
            scan_mode=run.scan_mode,
            model=params.get("model") or configured_model or os.environ.get("STRIX_LLM"),
            max_turns=params.get("max_turns"),
            max_budget_usd=params.get("max_budget_usd", 5.0),
        )

        summary = await run_scan(req, event_sink=on_event, status_sink=on_status)

        run.status = RunStatus.finalizing
        db.commit()

        _persist_findings(db, run, summary["findings"])
        _persist_usage(db, run, summary["usage"])

        run.status = RunStatus.completed
        run.ended_at = datetime.now(timezone.utc)
        db.commit()

    except Exception as exc:  # noqa: BLE001
        db.rollback()
        run = db.get(Run, run_id)
        if run is not None:
            run.status = RunStatus.failed
            run.error = str(exc)[:2000]
            run.ended_at = datetime.now(timezone.utc)
            db.commit()
        raise
    finally:
        db.close()


def _inject_byok_creds(db, org_id: str) -> str | None:
    """Load the local-development BYOK configuration into this worker process.

    The control plane currently stores base64-encoded keys for local development.
    Production must replace this with authenticated KMS decryption and per-job
    process isolation rather than mutating a long-lived worker environment.
    """
    config = db.query(LlmConfig).filter(LlmConfig.org_id == org_id).first()
    if config is None:
        return None
    if config.key_secret_id:
        secret = db.get(Secret, config.key_secret_id)
        if secret is None:
            raise ValueError("configured LLM key record is missing")
        try:
            api_key = base64.b64decode(secret.ciphertext.encode(), validate=True).decode()
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("configured LLM key cannot be decrypted") from exc
        os.environ["LLM_API_KEY"] = api_key
        # litellm routes OpenRouter calls via OPENROUTER_API_KEY; set it so the
        # auth header is populated regardless of which env var the engine reads.
        if config.model_id.startswith("openrouter/"):
            os.environ["OPENROUTER_API_KEY"] = api_key
        elif config.model_id.startswith("anthropic/"):
            os.environ["ANTHROPIC_API_KEY"] = api_key
        elif config.model_id.startswith("openai/"):
            os.environ["OPENAI_API_KEY"] = api_key
    os.environ["STRIX_LLM"] = config.model_id
    return config.model_id


def _targets_for(run: Run) -> list[str]:
    targets = (run.params or {}).get("targets", [])
    if not isinstance(targets, list) or not all(isinstance(item, str) for item in targets):
        raise ValueError("run params contain invalid targets")
    if not targets:
        raise ValueError("run has no targets")
    return targets


def _persist_findings(db, run: Run, findings: list[dict]) -> None:
    for f in findings:
        severity = str(f.get("severity", "info")).lower()
        if severity not in {item.value for item in Severity}:
            severity = Severity.info.value
        db.add(
            Finding(
                run_id=run.id,
                severity=Severity(severity),
                cwe=f.get("cwe"),
                owasp=f.get("owasp"),
                title=f.get("title", "finding"),
                poc_ref=f.get("poc_ref"),
                dedupe_key=f.get("dedupe_key"),
            )
        )
    db.commit()


def _persist_usage(db, run: Run, usage: dict) -> None:
    run.tokens_in = usage.get("tokens_in", 0)
    run.tokens_out = usage.get("tokens_out", 0)
    run.cost_cents = usage.get("cost_cents", 0)
    db.add(
        UsageEvent(
            org_id=run.org_id,
            run_id=run.id,
            tokens=run.tokens_in + run.tokens_out,
            cost_cents=run.cost_cents,
        )
    )
    db.commit()
