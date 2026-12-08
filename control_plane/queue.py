"""Job queue abstraction.

MVP uses Redis + RQ. Swap for SQS or Temporal in production (the architecture
doc recommends Temporal for long-running, cancellable, heartbeated scans).

The control plane only ENQUEUES. Quotas are enforced here, before enqueue —
never in the worker.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from .models import Org, Plan, Run, UsageEvent

_QUEUE_NAME = "scans"

# Monthly plan limits. None = unlimited. cost caps are in US cents.
#   runs:  number of scans that may be launched per calendar month
#   spend: month-to-date LLM spend ceiling (platform-tier / included budget)
#   run_budget_usd: the most a single run may be allowed to spend
_PLAN_LIMITS: dict[Plan, dict[str, int | None]] = {
    Plan.free: {"runs": 10, "spend_cents": 500, "run_budget_usd": 5},        # ~$5 of included spend
    Plan.pro: {"runs": 500, "spend_cents": 50_000, "run_budget_usd": 100},   # ~$500
    Plan.enterprise: {"runs": None, "spend_cents": None, "run_budget_usd": None},  # contract-governed
}


def check_run_budget_or_raise(org: Org, max_budget_usd: float | None) -> None:
    """Refuse a per-run budget above the plan's ceiling (or a missing one).

    The month-to-date check above runs only before launch, so without this a
    single run could spend far past the plan's cap.
    """
    limits = _PLAN_LIMITS.get(org.plan, _PLAN_LIMITS[Plan.free])
    cap = limits["run_budget_usd"]
    if cap is None:
        return
    if max_budget_usd is None or max_budget_usd > cap:
        raise HTTPException(
            422,
            f"max_budget_usd must be set and at most {cap} on the '{org.plan.value}' plan.",
        )


def enqueue_scan(run_id: str) -> None:
    """Enqueue a scan job by run id. The worker loads the Run row itself."""
    try:
        from redis import Redis
        from rq import Queue
    except ImportError as e:  # keep the module importable without redis/rq installed
        raise RuntimeError("pip install redis rq to use the default queue") from e

    redis = Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:56379/0"))
    q = Queue(_QUEUE_NAME, connection=redis)
    # Import path the worker process must be able to resolve:
    q.enqueue("worker.tasks.run_scan_job", run_id, job_timeout="2h")


def check_quota_or_raise(db: Session, org: Org) -> None:
    """Enforce plan limits BEFORE enqueue, based on month-to-date usage.

    Raises HTTP 429 (over run count) or 402 (over spend) when the org has hit
    its plan cap. Enterprise plans are uncapped here and governed by contract.
    """
    limits = _PLAN_LIMITS.get(org.plan, _PLAN_LIMITS[Plan.free])

    now = datetime.now(timezone.utc)
    month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)

    run_cap = limits["runs"]
    if run_cap is not None:
        runs_this_month = (
            db.query(func.count(Run.id))
            .filter(Run.org_id == org.id, Run.created_at >= month_start)
            .scalar()
            or 0
        )
        if runs_this_month >= run_cap:
            raise HTTPException(
                429,
                f"Monthly scan limit reached for the '{org.plan.value}' plan "
                f"({run_cap} runs). Upgrade your plan to launch more scans.",
            )

    spend_cap = limits["spend_cents"]
    if spend_cap is not None:
        spend_this_month = (
            db.query(func.coalesce(func.sum(UsageEvent.cost_cents), 0))
            .filter(UsageEvent.org_id == org.id, UsageEvent.at >= month_start)
            .scalar()
            or 0
        )
        if spend_this_month >= spend_cap:
            raise HTTPException(
                402,
                f"Monthly spend limit reached for the '{org.plan.value}' plan "
                f"(${spend_cap / 100:.2f}). Add billing or upgrade to continue.",
            )
