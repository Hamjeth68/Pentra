"""Security audit trail.

One structured log line per security-relevant action (who, which org, what,
on which object), written to the ``pentra.audit`` logger so it can be routed
to an append-only sink separately from application logs. Never pass secrets,
keys or tokens as detail values.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import Request

from .models import Org

_audit_log = logging.getLogger("pentra.audit")


def _principal(request: Request | None) -> str:
    if request is None:
        return "unknown"
    state = request.state
    subject = getattr(state, "principal_subject", None)
    if subject:
        return f"user:{subject}"
    key_id = getattr(state, "api_key_id", None)
    if key_id:
        return f"api_key:{key_id}"
    return "dev-auth" if getattr(state, "principal_role", None) else "unknown"


def audit(action: str, org: Org, request: Request | None = None, **detail: Any) -> None:
    """Record ``action`` (e.g. ``api_key.create``) taken in ``org``."""
    role = getattr(getattr(request, "state", None), "principal_role", None)
    _audit_log.info(
        json.dumps(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "org_id": org.id,
                "principal": _principal(request),
                "role": getattr(role, "value", role),
                **{k: v for k, v in detail.items() if v is not None},
            },
            default=str,
        )
    )
