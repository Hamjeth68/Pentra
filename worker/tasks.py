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
import os
from datetime import datetime, timezone

from sqlalchemy import select, update

from control_plane.crypto import decrypt as crypto_decrypt
from control_plane.db import SessionLocal
from control_plane.models import Finding, FindingStatus, LlmConfig, Run, RunStatus, Secret, Severity, UsageEvent
from control_plane.scope import ScopeError, resolve_authorized_scope
from engine.contract import ScanRequest, ScopeViolation, run_scan
from engine.scan_ops import build_instruction_context, scope_instruction, verify_instruction_context

# Some providers (notably Groq) validate tool JSON-schemas more strictly than the
# engine emits them — e.g. a tool with "required" but no "properties", which Groq
# rejects outright. litellm.modify_params lets litellm normalise these schemas
# per-provider so a strict provider still accepts the engine's tools; drop_params
# drops unsupported params instead of erroring. strix calls the same litellm
# singleton, so setting these here applies to every scan this worker runs.
import litellm  # noqa: E402

litellm.modify_params = True
litellm.drop_params = True

# Local development uses Pentra's Docker backend. A production deployment can
# explicitly select tenant-isolated after implementing worker/backend.py.
if os.environ.get("STRIX_RUNTIME_BACKEND", "docker") == "tenant-isolated":
    from worker import backend as _backend

    _backend.register()


# litellm resolves auth by the model-id's provider prefix. One source of truth
# for which env var each prefix needs, used both for the .env fallback and for
# the per-run BYOK injection below, so the two can never drift.
_PREFIX_ENV_VAR = {
    "openrouter/": "OPENROUTER_API_KEY",
    "anthropic/": "ANTHROPIC_API_KEY",
    "openai/": "OPENAI_API_KEY",
    "gemini/": "GEMINI_API_KEY",   # Google AI Studio (Gemini) — free tier
    "groq/": "GROQ_API_KEY",       # Groq — free tier
}


def _provider_env_var(model_id: str) -> str | None:
    for prefix, env_var in _PREFIX_ENV_VAR.items():
        if model_id.startswith(prefix):
            return env_var
    return None


def _sync_provider_key_env() -> None:
    """Mirror LLM_API_KEY into the provider-specific env var litellm expects.

    LLM_API_KEY is our internal name; we copy it to the provider var (e.g.
    GROQ_API_KEY) so litellm picks it up without a custom router config.
    """
    api_key = os.environ.get("LLM_API_KEY", "")
    if not api_key:
        return
    env_var = _provider_env_var(os.environ.get("STRIX_LLM", ""))
    if env_var:
        os.environ.setdefault(env_var, api_key)


# Sync at import time so any run that skips BYOK (no LlmConfig row) still
# has the correct provider key set from .env.
_sync_provider_key_env()


def run_scan_job(run_id: str) -> None:
    """Entry point RQ calls. Sync wrapper around the async engine drive."""
    asyncio.run(_run(run_id))


# How often the worker checks for a user cancel while the engine runs, and how
# long it waits for the engine to unwind after being cancelled.
_CANCEL_POLL_SECONDS = float(os.environ.get("PENTRA_CANCEL_POLL_SECONDS", "2"))
_CANCEL_GRACE_SECONDS = float(os.environ.get("PENTRA_CANCEL_GRACE_SECONDS", "30"))


def _transition(db, run_id: str, to: RunStatus, *, from_: tuple[RunStatus, ...] | None = None,
                commit: bool = True, **fields) -> bool:
    """Atomically move a run to ``to`` unless it has been cancelled.

    A conditional UPDATE, so a cancel written by the API between our read and
    our write is never overwritten. ``from_`` further restricts the allowed
    source statuses. With ``commit=False`` the caller finishes the
    transaction (the UPDATE holds the row lock until then). Returns False
    when no row changed.
    """
    stmt = update(Run).where(Run.id == run_id, Run.status != RunStatus.cancelled)
    if from_ is not None:
        stmt = stmt.where(Run.status.in_(from_))
    result = db.execute(stmt.values(status=to, **fields).execution_options(synchronize_session=False))
    if commit:
        db.commit()
    return result.rowcount == 1


def _is_cancelled(run_id: str) -> bool:
    """Read the current status in a fresh session (no stale identity map)."""
    s = SessionLocal()
    try:
        return s.execute(select(Run.status).where(Run.id == run_id)).scalar_one_or_none() == RunStatus.cancelled
    finally:
        s.close()


async def _await_unless_cancelled(task: asyncio.Task, run_id: str) -> bool:
    """Wait for the engine task; cancel it if the run is cancelled meanwhile.

    Returns True when the run was cancelled (the task has been cancelled and
    given up to _CANCEL_GRACE_SECONDS to clean up), False when it finished.
    """
    while True:
        done, _ = await asyncio.wait({task}, timeout=_CANCEL_POLL_SECONDS)
        if task in done:
            return False
        if await asyncio.to_thread(_is_cancelled, run_id):
            task.cancel()
            try:
                await asyncio.wait_for(task, timeout=_CANCEL_GRACE_SECONDS)
            except (asyncio.CancelledError, asyncio.TimeoutError):
                pass
            except Exception:  # noqa: BLE001 — engine errors during teardown are expected
                pass
            return True


def _finish_cancelled(db, run_id: str, usage: dict | None = None) -> None:
    """Record teardown time and any usage the engine reported before cancel.

    Findings from a cancelled run are discarded; usage is still billed.
    """
    run = db.get(Run, run_id)
    if run is None:
        return
    db.refresh(run)
    if run.ended_at is None:
        run.ended_at = datetime.now(timezone.utc)
    if usage is None:
        try:
            from engine.adapter import collect_usage

            usage = collect_usage(run_id)
        except Exception:  # noqa: BLE001 — usage is best effort on cancel
            usage = None
    if usage and (usage.get("tokens_in") or usage.get("tokens_out") or usage.get("cost_cents")):
        _persist_usage(db, run, usage, commit=False)
    db.commit()


async def _run(run_id: str) -> None:
    db = SessionLocal()
    try:
        run = db.get(Run, run_id)
        if run is None:
            return

        # Only a queued run may start; a cancelled (or already started) run is left alone.
        if not _transition(db, run_id, RunStatus.running, from_=(RunStatus.queued,),
                           started_at=datetime.now(timezone.utc)):
            return
        db.refresh(run)

        # Re-check scope at execution time. Never trust that the run's stored
        # targets are still authorized: a target may have been deleted or
        # unverified while the run sat in the queue.
        targets = _targets_for(run)
        allowlist = resolve_authorized_scope(db, run.org_id, targets)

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

        instruction = f"{scope_instruction(allowlist)}\n\n{instruction}"

        req = ScanRequest(
            scan_id=run.id,
            targets=targets,
            instruction=instruction,
            scan_mode=run.scan_mode,
            model=params.get("model") or configured_model or os.environ.get("STRIX_LLM"),
            max_turns=params.get("max_turns"),
            max_budget_usd=params.get("max_budget_usd", 5.0),
            scope_allowlist=allowlist,
        )

        engine_task = asyncio.create_task(run_scan(req, event_sink=on_event, status_sink=on_status))
        if await _await_unless_cancelled(engine_task, run_id):
            _finish_cancelled(db, run_id)
            return
        summary = engine_task.result()

        if not _transition(db, run_id, RunStatus.finalizing):
            _finish_cancelled(db, run_id, summary.get("usage"))
            return

        # One transaction: flip to completed only if not cancelled, and write
        # findings + usage only if that flip happened. A cancel that lands
        # first wins and the findings are discarded.
        if _transition(db, run_id, RunStatus.completed, commit=False, ended_at=datetime.now(timezone.utc)):
            _persist_findings(db, run, summary["findings"], commit=False)
            _persist_usage(db, run, summary["usage"], commit=False)
            db.commit()
        else:
            db.rollback()
            _finish_cancelled(db, run_id, summary.get("usage"))

    except Exception as exc:  # noqa: BLE001
        db.rollback()
        _transition(
            db,
            run_id,
            RunStatus.failed,
            error=_classify_failure(exc),
            ended_at=datetime.now(timezone.utc),
        )
        raise
    finally:
        db.close()


def _classify_failure(exc: Exception) -> str:
    """Turn a raw engine/LLM exception into a short, user-facing error.

    The LLM provider failures (out of credits, bad key, rate limit) arrive as
    huge litellm/provider JSON blobs. Storing str(exc)[:2000] leaves the user
    with a truncated stack trace. Map the common cases to a clear message with a
    remediation hint; the full traceback still goes to the worker logs via the
    re-raise. Unclassified failures get a generic message, never the raw text.
    """
    text = str(exc)
    low = text.lower()

    if isinstance(exc, (ScopeError, ScopeViolation)):
        return f"Scope check failed before the scan started: {text[:500]}"

    # Matched by class name so this module does not import the agents SDK.
    if type(exc).__name__ == "ModelRefusalError" or "content filter" in low:
        return (
            "The LLM provider's content filter withheld a response, so the scan "
            "stopped. Check the provider's policy for authorized security testing, "
            "or choose a different model in Settings, then re-run."
        )

    if "402" in low or "requires more credits" in low or "insufficient" in low or "exceeded your current quota" in low:
        return (
            "LLM provider rejected the request: the account is out of credits "
            "(or the model's token reservation exceeds the remaining balance). "
            "Add credits with your provider, or choose a cheaper model / smaller "
            "token budget, then re-run."
        )
    if "401" in low or "invalid api key" in low or "no auth credentials" in low or "authentication" in low:
        return (
            "LLM provider rejected the API key (invalid, revoked, or missing). "
            "Re-save a valid key for this provider in Settings, then re-run."
        )
    if "429" in low or "rate limit" in low or "rate-limit" in low:
        return (
            "LLM provider rate-limited the request. Wait and retry, or upgrade "
            "the provider plan for higher throughput."
        )
    if "model_not_found" in low or "is not a valid model" in low or "does not exist" in low:
        return (
            "The selected model is not available to this key/provider. Pick a "
            "different model in Settings, then re-run."
        )
    # Unknown failure: don't store raw text (any org member can read run.error,
    # and provider errors can carry URLs or keys). The full traceback goes to
    # the worker logs through the re-raise in _run.
    return f"Scan failed with an unexpected {type(exc).__name__}. Check the worker logs for details."


def _inject_byok_creds(db, org_id: str) -> str | None:
    """Load the local-development BYOK configuration into this worker process.

    Keys are sealed with AES-256-GCM (control_plane.crypto) and decrypted here
    with the shared SECRET_ENC_KEY. Production should move to per-job process
    isolation and envelope encryption rather than mutating a long-lived worker
    environment; both slot in behind crypto.decrypt().
    """
    config = db.query(LlmConfig).filter(LlmConfig.org_id == org_id).first()
    if config is None:
        return None
    if config.key_secret_id:
        secret = db.get(Secret, config.key_secret_id)
        if secret is None:
            raise ValueError("configured LLM key record is missing")
        try:
            api_key = crypto_decrypt(secret.ciphertext)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("configured LLM key cannot be decrypted") from exc
        os.environ["LLM_API_KEY"] = api_key
        # Populate the provider-specific env var litellm reads for this model
        # (same single source of truth as the .env fallback above).
        env_var = _provider_env_var(config.model_id)
        if env_var:
            os.environ[env_var] = api_key
    else:
        # No stored key: use the platform key for this model's provider. The
        # engine passes LLM_API_KEY to litellm as the default for EVERY
        # provider, so a key for another provider left in LLM_API_KEY would be
        # sent to the wrong vendor and fail auth.
        env_var = _provider_env_var(config.model_id)
        provider_key = os.environ.get(env_var, "") if env_var else ""
        if provider_key:
            os.environ["LLM_API_KEY"] = provider_key
    os.environ["STRIX_LLM"] = config.model_id
    return config.model_id


def _targets_for(run: Run) -> list[str]:
    targets = (run.params or {}).get("targets", [])
    if not isinstance(targets, list) or not all(isinstance(item, str) for item in targets):
        raise ValueError("run params contain invalid targets")
    if not targets:
        raise ValueError("run has no targets")
    return targets


def _persist_findings(db, run: Run, findings: list[dict], *, commit: bool = True) -> None:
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
    if commit:
        db.commit()


def _persist_usage(db, run: Run, usage: dict, *, commit: bool = True) -> None:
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
    if commit:
        db.commit()
