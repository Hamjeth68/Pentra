"""Shared test helpers."""

from __future__ import annotations

from fastapi import Request

from control_plane.models import Org, Role


def as_principal(org: Org, role: Role = Role.owner):
    """Dependency override for ``authenticate`` that also sets the caller's role.

    ``require_role`` treats a request with no resolved role as a viewer, so a
    bare ``lambda: org`` override no longer passes write checks. Tests that
    act as a privileged user say so explicitly with this helper.
    """

    def _dep(request: Request) -> Org:
        request.state.principal_role = role
        return org

    return _dep
