"""Job queue abstraction.

MVP uses Redis + RQ. Swap for SQS or Temporal in production (the architecture
doc recommends Temporal for long-running, cancellable, heartbeated scans).

The control plane only ENQUEUES. Quotas are enforced here, before enqueue —
never in the worker.
"""

from __future__ import annotations

import os

_QUEUE_NAME = "scans"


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


def check_quota_or_raise(org_id: str) -> None:
    """Enforce plan limits BEFORE enqueue. Wire to your plans/usage tables.

    Raise a 402/429-mapped exception when the org is over its scan or spend cap.
    """
    # TODO: query plan + month-to-date usage_events; raise if over limit.
    return None
