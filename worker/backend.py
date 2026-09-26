"""Custom sandbox backend registration — the §3 isolation seam.

Importing this module registers a tenant-isolated backend with the engine so
that setting STRIX_RUNTIME_BACKEND=tenant-isolated routes every scan through
YOUR isolation instead of the shared local Docker daemon.

This stub shows the contract and the required controls. Implementing the actual
provisioning (Firecracker microVM / gVisor pod / K8s Job) is Phase 2 and is the
real engineering in this product.
"""

from __future__ import annotations

from typing import Any


def register() -> None:
    """Register the tenant-isolated backend. Call once at worker startup."""
    from strix.runtime.backends import register_backend

    register_backend(
        "tenant-isolated",
        _tenant_isolated_backend,
        supports_bind_mounts=False,   # no host bind mounts across tenants
    )


async def _tenant_isolated_backend(*args: Any, **kwargs: Any) -> Any:
    """Provision an isolated sandbox for ONE run and return a session handle.

    Match the SandboxBackend contract in strix/runtime/backends.py (study
    _docker_backend and session_manager.create_or_reuse for the exact shape,
    which is pinned to your Pentra version).

    Required controls for every sandbox (architecture doc §3, §7):
      - isolation: Firecracker microVM / gVisor / K8s Job — NOT the shared daemon
      - no host network; no access to control-plane network or cloud metadata IP
      - egress firewalled to the run's authorized target scope ONLY
      - CPU / memory / pids / wall-clock caps
      - read-only rootfs where possible; source staged in, not bind-mounted
      - ephemeral: destroyed on completion (cleanup path)
      - per-tenant credential scope
    """
    raise NotImplementedError(
        "Implement tenant isolation before running multi-tenant scans. "
        "See strix/runtime/backends.py (_docker_backend) for the contract."
    )
