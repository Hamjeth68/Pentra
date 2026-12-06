"""Engine contract — the platform's boundary with any scan engine.

The control plane, worker and benchmark harness talk to engines only through
this module. An engine is anything implementing ``ScanEngine``: it takes a
``ScanRequest`` and returns a ``ScanResult`` of *candidate* findings. Today the
only implementation is ``StrixEngine`` (engine/strix_engine.py), which wraps
the Apache-2.0 Strix engine via engine/adapter.py. Our own engine plugs in by
registering under a new name and selecting it with ``PENTRA_ENGINE``.

Invariants enforced here, for every engine:
  * scope is checked before an engine is started (``assert_in_scope``);
  * the result is normalized into platform types before anything persists it.

This module must not import ``strix`` — not even lazily.
"""

from __future__ import annotations

import importlib
import os
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable

# Sandbox image the engine runs tools in. Strix's image is the current default.
DEFAULT_IMAGE = os.environ.get("STRIX_IMAGE", "ghcr.io/usestrix/strix-sandbox:1.3.0")

DEFAULT_ENGINE = "strix"

# (event_type, payload)
EventSink = Callable[[str, Any], None]
# phase string
StatusSink = Callable[[str], None]


@dataclass
class ScanRequest:
    """A tenant's scan request, normalized before it touches any engine."""

    scan_id: str
    targets: list[str]                       # e.g. ["./repo", "https://app.example.com"]
    instruction: str = ""
    scan_mode: str = "deep"
    model: str | None = None                 # BYOK model id, e.g. "openrouter/z-ai/glm-5.3"
    max_turns: int | None = None
    max_budget_usd: float | None = None      # hard cost cap — ALWAYS set this in prod
    image: str = DEFAULT_IMAGE
    local_sources: list[dict[str, Any]] = field(default_factory=list)
    # Verified scope from control_plane.scope. Engines must refuse any target
    # not in it; a tenant-isolated sandbox must use it as its egress policy.
    scope_allowlist: list[str] = field(default_factory=list)


class ScopeViolation(ValueError):
    """A scan request names a target outside its authorized allowlist."""


def assert_in_scope(req: ScanRequest) -> None:
    if not req.scope_allowlist:
        raise ScopeViolation("scan request has no authorized scope")
    outside = [t for t in req.targets if t not in req.scope_allowlist]
    if outside:
        raise ScopeViolation(f"targets outside authorized scope: {outside!r}")


_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _opt_str(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


@dataclass(frozen=True)
class CandidateFinding:
    """A finding as an engine reports it — unvalidated until the platform says so."""

    title: str
    severity: str = "info"
    cwe: str | None = None
    owasp: str | None = None
    poc_ref: str | None = None
    dedupe_key: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "CandidateFinding":
        severity = str(raw.get("severity") or "info").lower()
        return cls(
            title=str(raw.get("title") or "Untitled finding"),
            severity=severity if severity in _SEVERITIES else "info",
            cwe=_opt_str(raw.get("cwe")),
            owasp=_opt_str(raw.get("owasp")),
            poc_ref=_opt_str(raw.get("poc_ref")),
            dedupe_key=_opt_str(raw.get("dedupe_key")),
        )


@dataclass(frozen=True)
class Usage:
    tokens_in: int = 0
    tokens_out: int = 0
    cost_cents: int = 0
    model: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "Usage":
        raw = raw or {}
        return cls(
            tokens_in=int(raw.get("tokens_in") or 0),
            tokens_out=int(raw.get("tokens_out") or 0),
            cost_cents=int(raw.get("cost_cents") or 0),
            model=_opt_str(raw.get("model")),
        )


@dataclass(frozen=True)
class ScanResult:
    scan_id: str
    engine: str
    completed: bool
    findings: tuple[CandidateFinding, ...] = ()
    usage: Usage = Usage()
    report_path: str | None = None

    @classmethod
    def from_summary(cls, engine: str, summary: dict[str, Any]) -> "ScanResult":
        """Build from the dict summary engine/adapter.py has always returned."""
        return cls(
            scan_id=str(summary["scan_id"]),
            engine=engine,
            completed=bool(summary.get("completed")),
            findings=tuple(
                CandidateFinding.from_dict(f) for f in summary.get("findings") or () if isinstance(f, dict)
            ),
            usage=Usage.from_dict(summary.get("usage")),
            report_path=_opt_str(summary.get("report_path")),
        )

    def to_summary(self) -> dict[str, Any]:
        """The dict shape worker/tasks.py persists (findings + usage + report)."""
        return {
            "scan_id": self.scan_id,
            "engine": self.engine,
            "completed": self.completed,
            "findings": [asdict(f) for f in self.findings],
            "usage": asdict(self.usage),
            "report_path": self.report_path,
        }


@runtime_checkable
class ScanEngine(Protocol):
    name: str

    async def run(
        self,
        req: ScanRequest,
        *,
        event_sink: EventSink | None = None,
        status_sink: StatusSink | None = None,
    ) -> ScanResult: ...


# name -> factory. Built-in engines are imported lazily so selecting one never
# imports another engine's dependencies.
_BUILTIN: dict[str, str] = {"strix": "engine.strix_engine:StrixEngine"}
_REGISTRY: dict[str, Callable[[], ScanEngine]] = {}


def register_engine(name: str, factory: Callable[[], ScanEngine]) -> None:
    _REGISTRY[name] = factory


def available_engines() -> list[str]:
    return sorted(set(_BUILTIN) | set(_REGISTRY))


def get_engine(name: str | None = None) -> ScanEngine:
    """Return the engine named, else ``PENTRA_ENGINE``, else Strix."""
    name = name or os.environ.get("PENTRA_ENGINE") or DEFAULT_ENGINE
    factory = _REGISTRY.get(name)
    if factory is None and name in _BUILTIN:
        module_name, attr = _BUILTIN[name].split(":")
        factory = getattr(importlib.import_module(module_name), attr)
    if factory is None:
        raise ValueError(f"unknown scan engine {name!r}; available: {', '.join(available_engines())}")
    engine = factory()
    if not isinstance(engine, ScanEngine):
        raise TypeError(f"engine {name!r} does not implement ScanEngine")
    return engine


async def run_engine(
    req: ScanRequest,
    *,
    engine: ScanEngine | None = None,
    event_sink: EventSink | None = None,
    status_sink: StatusSink | None = None,
) -> ScanResult:
    """Scope-check, then run one scan on the selected engine."""
    assert_in_scope(req)  # before choosing or starting any engine
    engine = engine or get_engine()
    result = await engine.run(req, event_sink=event_sink, status_sink=status_sink)
    if not isinstance(result, ScanResult):
        raise TypeError(f"engine {engine.name!r} returned {type(result).__name__}, not ScanResult")
    if result.scan_id != req.scan_id:
        raise ValueError(f"engine {engine.name!r} returned results for a different scan")
    return result


async def run_scan(
    req: ScanRequest,
    *,
    event_sink: EventSink | None = None,
    status_sink: StatusSink | None = None,
) -> dict[str, Any]:
    """Worker entry point: run the configured engine, return the persisted summary."""
    result = await run_engine(req, event_sink=event_sink, status_sink=status_sink)
    return result.to_summary()
