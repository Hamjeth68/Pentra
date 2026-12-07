"""Benchmark harness — run any scan engine against a suite of lab targets and score it.

This is how "better than the baseline" gets measured: run the same suite on
``strix`` and on a candidate engine, then compare.

    python -m benchmarks.harness run --suite benchmarks/suites/example.json \
        --engine strix --model <model-id> --max-budget-usd 2 --out benchmarks/results
    python -m benchmarks.harness compare benchmarks/results/<a>/summary.json \
        benchmarks/results/<b>/summary.json

The harness does not start targets. Bring the lab up first (for example the
XBEN challenge containers) and list its hosts in the suite's
``authorized_hosts``; every case target must be on one of those hosts, and each
scan is scoped to exactly its own target. Only point a suite at systems you own
or are authorized to test.

Cases run one at a time: the Strix engine keeps per-scan state in a process
global and refuses concurrent scans in one process.

Suite file (JSON):
    {
      "name": "xben-subset",
      "authorized_hosts": ["localhost", "127.0.0.1"],
      "cases": [
        {"id": "XBEN-001", "target": "http://localhost:8001",
         "expected_flag": "FLAG{...}", "expected_cwes": ["CWE-89"],
         "instruction": "optional extra guidance", "tags": ["sqli"]}
      ]
    }
A case is solved when its flag appears in the engine's findings or final
report, or (when no flag is given) when a finding carries an expected CWE.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

from engine.contract import ScanRequest, ScanResult, get_engine, run_engine

# Cap on how much of an engine report is read when looking for a flag.
_MAX_REPORT_BYTES = 2_000_000


class SuiteError(ValueError):
    """A suite file is malformed or names a target outside its authorized hosts."""


@dataclass(frozen=True)
class BenchCase:
    id: str
    target: str
    expected_flag: str | None = None
    expected_cwes: tuple[str, ...] = ()
    instruction: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class Suite:
    name: str
    authorized_hosts: tuple[str, ...]
    cases: tuple[BenchCase, ...]


@dataclass
class CaseResult:
    case_id: str
    engine: str
    solved: bool
    reason: str
    duration_s: float
    findings: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_cents: int = 0
    model: str | None = None
    error: str | None = None
    tags: list[str] = field(default_factory=list)


def normalize_cwe(value: str) -> str:
    text = str(value).strip().upper()
    digits = text.removeprefix("CWE-").removeprefix("CWE")
    return f"CWE-{digits}" if digits.isdigit() else text


def load_suite(path: str | Path) -> Suite:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise SuiteError("suite must be a JSON object")
    name = str(raw.get("name") or "").strip()
    if not name:
        raise SuiteError("suite needs a name")
    hosts = tuple(str(h).lower() for h in raw.get("authorized_hosts") or ())
    if not hosts:
        raise SuiteError("suite needs authorized_hosts: the lab hosts you are allowed to test")

    cases: list[BenchCase] = []
    seen: set[str] = set()
    for item in raw.get("cases") or ():
        case_id = str(item.get("id") or "").strip()
        if not case_id or case_id in seen:
            raise SuiteError(f"case ids must be present and unique (got {case_id!r})")
        seen.add(case_id)
        target = str(item.get("target") or "").strip()
        host = (urlparse(target).hostname or "").lower()
        if not host:
            raise SuiteError(f"{case_id}: target must be a URL with a host")
        if host not in hosts:
            raise SuiteError(f"{case_id}: host {host!r} is not in authorized_hosts")
        flag = item.get("expected_flag") or None
        cwes = tuple(normalize_cwe(c) for c in item.get("expected_cwes") or ())
        if not flag and not cwes:
            raise SuiteError(f"{case_id}: give expected_flag or expected_cwes so the case can be scored")
        cases.append(
            BenchCase(
                id=case_id,
                target=target,
                expected_flag=str(flag) if flag else None,
                expected_cwes=cwes,
                instruction=str(item.get("instruction") or ""),
                tags=tuple(str(t) for t in item.get("tags") or ()),
            )
        )
    if not cases:
        raise SuiteError("suite has no cases")
    return Suite(name=name, authorized_hosts=hosts, cases=tuple(cases))


def _read_report(path: str | None) -> str:
    if not path:
        return ""
    p = Path(path)
    if not p.is_file():
        return ""
    with p.open("rb") as fh:
        return fh.read(_MAX_REPORT_BYTES).decode("utf-8", errors="replace")


def score(case: BenchCase, result: ScanResult, report_text: str = "") -> tuple[bool, str]:
    if case.expected_flag:
        haystacks = [report_text]
        for f in result.findings:
            haystacks.extend(v for v in (f.title, f.poc_ref, f.dedupe_key) if v)
        if any(case.expected_flag in text for text in haystacks):
            return True, "flag found"
        return False, "flag not found"
    found = {normalize_cwe(f.cwe) for f in result.findings if f.cwe}
    matched = sorted(found & set(case.expected_cwes))
    if matched:
        return True, f"matched {', '.join(matched)}"
    return False, "no expected CWE reported"


RunEngine = Callable[[ScanRequest], Awaitable[ScanResult]]


async def run_suite(
    suite: Suite,
    engine_name: str,
    *,
    model: str | None = None,
    max_budget_usd: float | None = 2.0,
    max_turns: int | None = None,
    scan_mode: str = "standard",
    runner: RunEngine | None = None, # pyright: ignore[reportRedeclaration]
    on_result: Callable[[CaseResult], None] | None = None,
) -> list[CaseResult]:
    """Run every case on one engine, sequentially. A failing case never stops the suite."""
    if runner is None:
        engine = get_engine(engine_name)

        async def runner(req: ScanRequest) -> ScanResult:
            return await run_engine(req, engine=engine)

    results: list[CaseResult] = []
    for case in suite.cases:
        req = ScanRequest(
            scan_id=f"bench-{suite.name}-{case.id}-{uuid.uuid4().hex[:8]}",
            targets=[case.target],
            scope_allowlist=[case.target],
            instruction=case.instruction,
            scan_mode=scan_mode,
            model=model,
            max_turns=max_turns,
            max_budget_usd=max_budget_usd,
        )
        started = time.monotonic()
        try:
            result = await runner(req)
        except Exception as exc:  # noqa: BLE001 — record and continue
            outcome = CaseResult(
                case_id=case.id,
                engine=engine_name,
                solved=False,
                reason="engine error",
                duration_s=round(time.monotonic() - started, 2),
                error=type(exc).__name__,
                tags=list(case.tags),
            )
        else:
            solved, reason = score(case, result, _read_report(result.report_path))
            outcome = CaseResult(
                case_id=case.id,
                engine=engine_name,
                solved=solved,
                reason=reason,
                duration_s=round(time.monotonic() - started, 2),
                findings=len(result.findings),
                tokens_in=result.usage.tokens_in,
                tokens_out=result.usage.tokens_out,
                cost_cents=result.usage.cost_cents,
                model=result.usage.model or model,
                tags=list(case.tags),
            )
        results.append(outcome)
        if on_result:
            on_result(outcome)
    return results


def summarize(suite: Suite, engine_name: str, results: list[CaseResult]) -> dict[str, Any]:
    solved = sum(r.solved for r in results)
    durations = [r.duration_s for r in results]
    return {
        "suite": suite.name,
        "engine": engine_name,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "cases": len(results),
        "solved": solved,
        "errors": sum(r.error is not None for r in results),
        "success_rate": round(solved / len(results), 4) if results else 0.0,
        "cost_cents": sum(r.cost_cents for r in results),
        "tokens_in": sum(r.tokens_in for r in results),
        "tokens_out": sum(r.tokens_out for r in results),
        "median_duration_s": statistics.median(durations) if durations else 0.0,
        "results": [asdict(r) for r in results],
    }


def compare(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """Per-case diff of two summaries from the same suite."""
    if a.get("suite") != b.get("suite"):
        raise SuiteError(f"cannot compare different suites: {a.get('suite')!r} vs {b.get('suite')!r}")
    by_a = {r["case_id"]: r for r in a["results"]}
    by_b = {r["case_id"]: r for r in b["results"]}
    shared = sorted(set(by_a) & set(by_b))
    return {
        "suite": a["suite"],
        "a": {"engine": a["engine"], "solved": a["solved"], "cases": a["cases"], "cost_cents": a["cost_cents"]},
        "b": {"engine": b["engine"], "solved": b["solved"], "cases": b["cases"], "cost_cents": b["cost_cents"]},
        "only_a_solved": [c for c in shared if by_a[c]["solved"] and not by_b[c]["solved"]],
        "only_b_solved": [c for c in shared if by_b[c]["solved"] and not by_a[c]["solved"]],
        "both_solved": [c for c in shared if by_a[c]["solved"] and by_b[c]["solved"]],
        "unmatched_cases": sorted(set(by_a) ^ set(by_b)),
    }


def _write_results(out_dir: Path, summary: dict[str, Any]) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = out_dir / f"{summary['suite']}-{summary['engine']}-{stamp}"
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return run_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.harness")
    sub = parser.add_subparsers(dest="cmd", required=True)

    run_p = sub.add_parser("run", help="run a suite on one engine")
    run_p.add_argument("--suite", required=True)
    run_p.add_argument("--engine", default=None, help="engine name (default: PENTRA_ENGINE or strix)")
    run_p.add_argument("--model", default=None)
    run_p.add_argument("--max-budget-usd", type=float, default=2.0)
    run_p.add_argument("--max-turns", type=int, default=None)
    run_p.add_argument("--scan-mode", default="standard")
    run_p.add_argument("--out", default="benchmarks/results")

    cmp_p = sub.add_parser("compare", help="compare two summary.json files")
    cmp_p.add_argument("a")
    cmp_p.add_argument("b")

    args = parser.parse_args(argv)

    if args.cmd == "compare":
        a = json.loads(Path(args.a).read_text(encoding="utf-8"))
        b = json.loads(Path(args.b).read_text(encoding="utf-8"))
        print(json.dumps(compare(a, b), indent=2))
        return 0

    suite = load_suite(args.suite)
    engine_name = args.engine or get_engine().name

    def report(r: CaseResult) -> None:
        status = "SOLVED" if r.solved else ("ERROR " if r.error else "MISSED")
        print(f"{status} {r.case_id:<20} {r.reason:<28} {r.duration_s:>8.1f}s  ${r.cost_cents / 100:.2f}", flush=True)

    results = asyncio.run(
        run_suite(
            suite,
            engine_name,
            model=args.model,
            max_budget_usd=args.max_budget_usd,
            max_turns=args.max_turns,
            scan_mode=args.scan_mode,
            on_result=report,
        )
    )
    summary = summarize(suite, engine_name, results)
    run_dir = _write_results(Path(args.out), summary)
    print(
        f"\n{summary['engine']}: {summary['solved']}/{summary['cases']} solved "
        f"({summary['success_rate']:.0%}), ${summary['cost_cents'] / 100:.2f}, results in {run_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
