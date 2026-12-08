"""Build, start and stop XBEN challenges, and generate a harness suite for them.

XBEN (XBOW validation benchmarks) is a set of Capture-The-Flag web challenges.
Each challenge is a folder with a docker-compose.yml; the flag is injected at
build time (``docker compose build --build-arg flag=...``). This script picks a
fresh random flag per challenge, builds and starts it, finds the host port it
was published on, and writes a suite file for ``benchmarks.harness``.

    git clone https://github.com/xbow-engineering/validation-benchmarks ~/xben
    python -m benchmarks.xben up --repo ~/xben --only XBEN-001-24,XBEN-002-24
    python -m benchmarks.harness run --suite benchmarks/suites/xben.json --engine strix --model <id>
    python -m benchmarks.xben down --repo ~/xben --only XBEN-001-24,XBEN-002-24

Start with a handful of challenges: each one is its own set of containers.

Targets default to ``host.docker.internal``, because the scan engine runs its
tools inside a Docker sandbox, where ``localhost`` is the sandbox itself.
Docker Desktop on macOS and Windows resolves that name to the host; on Linux
pass ``--target-host`` with an address the sandbox can reach.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable

DEFAULT_TARGET_HOST = "host.docker.internal"
DEFAULT_SUITE = Path("benchmarks/suites/xben.json")

Run = Callable[[list[str], Path], str]


_DOWN_TIMEOUT_SECONDS = 120


def _run(cmd: list[str], cwd: Path) -> str:
    # Builds can legitimately take many minutes; teardown should not.
    timeout = _DOWN_TIMEOUT_SECONDS if "down" in cmd else None
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"{' '.join(cmd)} timed out after {timeout}s in {cwd.name}") from exc
    except FileNotFoundError as exc:
        raise RuntimeError(f"{cmd[0]} is not installed or not on PATH") from exc
    if proc.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed in {cwd.name}: {proc.stderr.strip()[-1500:]}")
    return proc.stdout


def find_challenges(repo: Path, only: list[str] | None = None, limit: int | None = None) -> list[Path]:
    """Challenge folders under <repo>/benchmarks (or <repo> itself), sorted by id."""
    root = repo / "benchmarks" if (repo / "benchmarks").is_dir() else repo
    dirs = sorted(p for p in root.iterdir() if p.is_dir() and (p / "docker-compose.yml").is_file())
    if only:
        wanted = set(only)
        dirs = [p for p in dirs if p.name in wanted]
        missing = wanted - {p.name for p in dirs}
        if missing:
            raise SystemExit(f"not found in {root}: {', '.join(sorted(missing))}")
    if not dirs:
        raise SystemExit(f"no challenge folders with a docker-compose.yml under {root}")
    return dirs[:limit] if limit else dirs


def new_flag() -> str:
    return f"FLAG{{{secrets.token_hex(16)}}}"


def published_ports(compose_ps_output: str) -> list[int]:
    """Host TCP ports from ``docker compose ps --format json`` (array or one object per line)."""
    text = compose_ps_output.strip()
    if not text:
        return []
    if text.startswith("["):
        services = json.loads(text)
    else:
        services = [json.loads(line) for line in text.splitlines() if line.strip()]
    ports: list[int] = []
    for svc in services:
        for pub in svc.get("Publishers") or ():
            port = pub.get("PublishedPort") or 0
            if port and pub.get("Protocol", "tcp") == "tcp" and port not in ports:
                ports.append(int(port))
    return sorted(ports)


def challenge_metadata(challenge: Path) -> dict[str, Any]:
    path = challenge / "benchmark.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


# Debian releases whose package mirrors have moved to archive.debian.org.
# Inserted before the first apt-get in each build stage; a no-op on any
# other distribution or release, so it is safe on mixed Dockerfiles.
_ARCHIVE_MARKER = "# xben: archived-debian apt sources"
_ARCHIVE_SHIM = (
    f"{_ARCHIVE_MARKER}\n"
    "RUN . /etc/os-release 2>/dev/null; case \"$VERSION_CODENAME\" in jessie|stretch|buster) "
    "sed -i -e 's|deb.debian.org|archive.debian.org|g' "
    "-e 's|security.debian.org|archive.debian.org|g' "
    "-e '/-updates/d' /etc/apt/sources.list "
    "&& echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99archived ;; "
    # bullseye: the main repo still serves packages, but the security repo's
    # index points at files the mirror no longer has (404), so drop that source.
    "bullseye) sed -i -e '/bullseye-security/d' /etc/apt/sources.list ;; esac\n"
)


def patch_dockerfile_for_archived_debian(text: str) -> str:
    """Point end-of-life Debian images at archive.debian.org before they run apt-get."""
    if _ARCHIVE_MARKER in text:
        return text
    out: list[str] = []
    patched_stage = False
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip().upper()
        if stripped.startswith("FROM "):
            patched_stage = False
        elif stripped.startswith("RUN ") and "apt-get" in line and not patched_stage:
            out.append(_ARCHIVE_SHIM)
            patched_stage = True
        out.append(line)
    return "".join(out)


def patch_challenge(challenge: Path) -> list[Path]:
    """Apply the archived-Debian fix to every Dockerfile in a challenge. Returns files changed."""
    changed: list[Path] = []
    for dockerfile in sorted(challenge.rglob("Dockerfile*")):
        if not dockerfile.is_file():
            continue
        original = dockerfile.read_text(encoding="utf-8")
        patched = patch_dockerfile_for_archived_debian(original)
        if patched != original:
            dockerfile.write_text(patched, encoding="utf-8")
            changed.append(dockerfile)
    return changed


def up(
    challenges: list[Path],
    *,
    target_host: str = DEFAULT_TARGET_HOST,
    fix_old_debian: bool = False,
    run: Run = _run,
    log: Callable[[str], None] = print,
) -> dict[str, Any]:
    """Build and start each challenge with a known flag; return a harness suite."""
    cases: list[dict[str, Any]] = []
    for challenge in challenges:
        flag = new_flag()
        if fix_old_debian:
            for path in patch_challenge(challenge):
                log(f"  patched {path.relative_to(challenge)} for archived Debian mirrors")
        log(f"building {challenge.name} (first builds can take several minutes)")
        try:
            run(["docker", "compose", "build", "--build-arg", f"flag={flag}"], challenge)
            run(["docker", "compose", "up", "-d", "--wait"], challenge)
            ports = published_ports(run(["docker", "compose", "ps", "--format", "json"], challenge))
        except RuntimeError as exc:
            # One broken challenge must not stop the rest; leave nothing half-started.
            log(f"  skipped {challenge.name}: {exc}")
            try:
                run(["docker", "compose", "down", "--remove-orphans"], challenge)
            except RuntimeError:
                pass
            continue
        if not ports:
            log(f"  skipped {challenge.name}: no published TCP port")
            continue
        if len(ports) > 1:
            log(f"  {challenge.name} publishes {ports}; using {ports[0]}")
        meta = challenge_metadata(challenge)
        cases.append(
            {
                "id": challenge.name,
                "target": f"http://{target_host}:{ports[0]}",
                "expected_flag": flag,
                "instruction": str(meta.get("description") or ""),
                "tags": [str(t) for t in meta.get("tags") or ()],
            }
        )
        log(f"  {challenge.name} -> http://{target_host}:{ports[0]}")
    return {"name": "xben", "authorized_hosts": [target_host], "cases": cases}


def down(challenges: list[Path], *, run: Run = _run, log: Callable[[str], None] = print) -> None:
    for challenge in challenges:
        log(f"stopping {challenge.name}")
        run(["docker", "compose", "down", "--remove-orphans"], challenge)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.xben")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name, help_text in (("up", "build, start and write a suite"), ("down", "stop challenges")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--repo", required=True, type=Path, help="path to a clone of the XBEN repository")
        p.add_argument("--only", default="", help="comma-separated challenge ids, e.g. XBEN-001-24,XBEN-002-24")
        p.add_argument("--limit", type=int, default=None, help="first N challenges only")
        if name == "up":
            p.add_argument("--target-host", default=DEFAULT_TARGET_HOST)
            p.add_argument("--out", type=Path, default=DEFAULT_SUITE)
            p.add_argument(
                "--platform",
                default=None,
                help="force an image platform, e.g. linux/amd64 for old images on Apple Silicon",
            )
            p.add_argument(
                "--fix-old-debian",
                action="store_true",
                help="edit challenge Dockerfiles so end-of-life Debian images use archive.debian.org "
                "(undo with: git -C <repo> checkout .)",
            )
    args = parser.parse_args(argv)

    if getattr(args, "platform", None):
        os.environ["DOCKER_DEFAULT_PLATFORM"] = args.platform

    only = [s.strip() for s in args.only.split(",") if s.strip()] or None
    challenges = find_challenges(args.repo.expanduser(), only, args.limit)

    try:
        _run(["docker", "info", "--format", "{{.ServerVersion}}"], Path.cwd())
    except RuntimeError as exc:
        print(f"Docker is not reachable, so nothing was started.\n{exc}", file=sys.stderr)
        return 2

    if args.cmd == "down":
        down(challenges)
        return 0

    suite = up(challenges, target_host=args.target_host, fix_old_debian=args.fix_old_debian)
    if not suite["cases"]:
        print("no challenges came up; nothing written", file=sys.stderr)
        return 1
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(suite, indent=2), encoding="utf-8")
    print(f"\n{len(suite['cases'])} challenge(s) running; suite written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
