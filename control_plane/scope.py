"""Target scope authorization, shared by the API (at launch) and the worker
(at execution).

The API checks scope when a run is created, but a run can sit in the queue
while a target is deleted or loses verification. The worker therefore
re-resolves scope from the database immediately before it starts the engine;
the run's stored params are never trusted as proof of authorization.

The allowlist returned here comes from each verified Target's ``scope_json``.
It is passed to the engine adapter, which refuses scan targets outside it.

LIMITATION: nothing yet restricts the agent's network traffic at run time.
The local docker backend has no egress filtering and worker/backend.py is a
stub, so an agent that is told (or tricked) to contact another host can still
do so. This allowlist is the policy a tenant-isolated backend must enforce.
"""

from __future__ import annotations

import os

from sqlalchemy.orm import Session

from .models import Target


class ScopeError(Exception):
    """A requested target is not registered, verified and in scope."""


def unverified_targets_allowed() -> bool:
    """Local-dev bypass for the ownership gate.

    Enabled by PENTRA_ALLOW_UNVERIFIED_TARGETS or PENTRA_DEV_AUTH. A real
    deployment leaves both unset and the gate is enforced.
    """
    flags = (
        os.environ.get("PENTRA_ALLOW_UNVERIFIED_TARGETS", ""),
        os.environ.get("PENTRA_DEV_AUTH", ""),
    )
    return any(f.lower() in ("1", "true", "yes") for f in flags)


def resolve_authorized_scope(db: Session, org_id: str, targets: list[str]) -> list[str]:
    """Return the egress allowlist for ``targets`` or raise ScopeError.

    Every target must match a Target row owned by ``org_id`` that has been
    verified. The allowlist is the union of those rows' ``scope_json`` lists.
    In dev-bypass mode the targets themselves become the allowlist.
    """
    if not targets:
        raise ScopeError("run has no targets")
    if unverified_targets_allowed():
        return list(dict.fromkeys(targets))

    allowlist: list[str] = []
    for value in targets:
        target = (
            db.query(Target)
            .filter(
                Target.org_id == org_id,
                Target.value == value,
                Target.verified_at.isnot(None),
            )
            .first()
        )
        if target is None:
            raise ScopeError(
                f"Target not authorized: {value!r}. Register it (POST /v1/targets) "
                "and verify ownership before scanning."
            )
        entries = (target.scope_json or {}).get("allowlist") or [target.value]
        if value not in entries:
            raise ScopeError(f"Target {value!r} is outside its verified scope.")
        allowlist.extend(str(e) for e in entries)
    return list(dict.fromkeys(allowlist))
