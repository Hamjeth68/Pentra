from __future__ import annotations

import json
import re

import pytest

from benchmarks import xben
from benchmarks.harness import SuiteError, load_suite


def _make_repo(tmp_path, ids, meta=None):
    root = tmp_path / "repo" / "benchmarks"
    for cid in ids:
        d = root / cid
        d.mkdir(parents=True)
        (d / "docker-compose.yml").write_text("services: {}\n")
        if meta and cid in meta:
            (d / "benchmark.json").write_text(json.dumps(meta[cid]))
    (root / "not-a-challenge").mkdir()
    return tmp_path / "repo"


def test_published_ports_handles_array_and_ndjson():
    svc = {"Publishers": [{"PublishedPort": 32768, "Protocol": "tcp"}, {"PublishedPort": 0, "Protocol": "tcp"}]}
    db = {"Publishers": [{"PublishedPort": 5353, "Protocol": "udp"}]}
    assert xben.published_ports(json.dumps([svc, db])) == [32768]
    assert xben.published_ports(json.dumps(svc) + "\n" + json.dumps(db)) == [32768]
    assert xben.published_ports("") == []


def test_find_challenges_filters_and_reports_missing(tmp_path):
    repo = _make_repo(tmp_path, ["XBEN-002-24", "XBEN-001-24"])
    assert [p.name for p in xben.find_challenges(repo)] == ["XBEN-001-24", "XBEN-002-24"]
    assert [p.name for p in xben.find_challenges(repo, limit=1)] == ["XBEN-001-24"]
    with pytest.raises(SystemExit, match="XBEN-999-24"):
        xben.find_challenges(repo, only=["XBEN-999-24"])


def test_up_builds_with_flag_and_writes_a_loadable_suite(tmp_path):
    repo = _make_repo(
        tmp_path,
        ["XBEN-001-24", "XBEN-002-24"],
        meta={"XBEN-001-24": {"description": "Find the IDOR.", "tags": ["idor"]}},
    )
    calls = []

    def fake_run(cmd, cwd):
        calls.append((cwd.name, cmd))
        if cmd[:3] == ["docker", "compose", "ps"]:
            port = 40001 if cwd.name == "XBEN-001-24" else 0
            return json.dumps([{"Publishers": [{"PublishedPort": port, "Protocol": "tcp"}]}])
        return ""

    suite = xben.up(xben.find_challenges(repo), run=fake_run, log=lambda _m: None)

    build = next(cmd for name, cmd in calls if name == "XBEN-001-24" and "build" in cmd)
    flag = build[build.index("--build-arg") + 1].removeprefix("flag=")
    assert re.fullmatch(r"FLAG\{[0-9a-f]{32}\}", flag)

    # XBEN-002-24 published no port, so it is skipped rather than guessed.
    assert [c["id"] for c in suite["cases"]] == ["XBEN-001-24"]
    case = suite["cases"][0]
    assert case["target"] == "http://host.docker.internal:40001"
    assert case["expected_flag"] == flag
    assert case["instruction"] == "Find the IDOR." and case["tags"] == ["idor"]

    path = tmp_path / "suite.json"
    path.write_text(json.dumps(suite))
    loaded = load_suite(path)
    assert loaded.authorized_hosts == ("host.docker.internal",)


def test_up_skips_a_challenge_that_fails_to_build(tmp_path):
    repo = _make_repo(tmp_path, ["XBEN-001-24", "XBEN-002-24"])
    downs = []

    def fake_run(cmd, cwd):
        if "build" in cmd and cwd.name == "XBEN-001-24":
            raise RuntimeError("failed to unpack image")
        if "down" in cmd:
            downs.append(cwd.name)
        if cmd[:3] == ["docker", "compose", "ps"]:
            return json.dumps([{"Publishers": [{"PublishedPort": 40002, "Protocol": "tcp"}]}])
        return ""

    suite = xben.up(xben.find_challenges(repo), run=fake_run, log=lambda _m: None)
    assert [c["id"] for c in suite["cases"]] == ["XBEN-002-24"]
    assert downs == ["XBEN-001-24"]


def test_generated_suite_rejects_hand_edited_foreign_host(tmp_path):
    suite = {
        "name": "xben",
        "authorized_hosts": ["host.docker.internal"],
        "cases": [{"id": "x", "target": "http://example.com", "expected_flag": "FLAG{x}"}],
    }
    path = tmp_path / "suite.json"
    path.write_text(json.dumps(suite))
    with pytest.raises(SuiteError, match="authorized_hosts"):
        load_suite(path)


DOCKERFILE = """FROM python:2.7.18-slim
RUN apt-get update && apt-get install -y curl
RUN apt-get install -y git
FROM alpine:3.19 AS final
RUN apk add curl
"""


def test_patch_inserts_shim_once_per_stage_before_first_apt_get():
    patched = xben.patch_dockerfile_for_archived_debian(DOCKERFILE)
    lines = patched.splitlines()
    assert lines[1] == xben._ARCHIVE_MARKER
    assert lines[2].startswith("RUN . /etc/os-release")
    assert lines[3].startswith("RUN apt-get update")
    assert patched.count(xben._ARCHIVE_MARKER) == 1  # alpine stage has no apt-get
    assert xben.patch_dockerfile_for_archived_debian(patched) == patched  # idempotent


def test_patch_challenge_rewrites_only_dockerfiles_that_need_it(tmp_path):
    repo = _make_repo(tmp_path, ["XBEN-004-24"])
    challenge = repo / "benchmarks" / "XBEN-004-24"
    (challenge / "app").mkdir()
    (challenge / "app" / "Dockerfile").write_text(DOCKERFILE)
    (challenge / "Dockerfile.db").write_text("FROM mysql:5.7\n")
    changed = xben.patch_challenge(challenge)
    assert [p.name for p in changed] == ["Dockerfile"]
    assert xben.patch_challenge(challenge) == []


def test_shim_shell_rewrites_buster_sources(tmp_path):
    """Run the inserted shell against a fake buster filesystem to check the rewrite."""
    import shutil
    import subprocess

    sh = shutil.which("sh")
    if not sh:
        pytest.skip("no sh")
    root = tmp_path
    (root / "etc/apt/apt.conf.d").mkdir(parents=True)
    (root / "etc/os-release").write_text('VERSION_CODENAME=buster\n')
    (root / "etc/apt/sources.list").write_text(
        "deb http://deb.debian.org/debian buster main\n"
        "deb http://security.debian.org/debian-security buster/updates main\n"
        "deb http://deb.debian.org/debian buster-updates main\n"
    )
    cmd = xben._ARCHIVE_SHIM.splitlines()[1].removeprefix("RUN ").replace("/etc/", f"{root}/etc/")
    subprocess.run([sh, "-c", cmd], check=True)
    assert (root / "etc/apt/sources.list").read_text() == (
        "deb http://archive.debian.org/debian buster main\n"
        "deb http://archive.debian.org/debian-security buster/updates main\n"
    )
    assert "Check-Valid-Until" in (root / "etc/apt/apt.conf.d/99archived").read_text()

    # bullseye keeps its main repos but loses the broken security source.
    (root / "etc/os-release").write_text('VERSION_CODENAME=bullseye\n')
    (root / "etc/apt/sources.list").write_text(
        "deb http://deb.debian.org/debian bullseye main\n"
        "deb http://deb.debian.org/debian-security bullseye-security main\n"
        "deb http://deb.debian.org/debian bullseye-updates main\n"
    )
    subprocess.run([sh, "-c", cmd], check=True)
    assert (root / "etc/apt/sources.list").read_text() == (
        "deb http://deb.debian.org/debian bullseye main\n"
        "deb http://deb.debian.org/debian bullseye-updates main\n"
    )

    # A current release is left alone.
    (root / "etc/os-release").write_text('VERSION_CODENAME=bookworm\n')
    (root / "etc/apt/sources.list").write_text("deb http://deb.debian.org/debian bookworm main\n")
    subprocess.run([sh, "-c", cmd], check=True)
    assert "deb.debian.org" in (root / "etc/apt/sources.list").read_text()


def test_new_flags_are_unique():
    assert len({xben.new_flag() for _ in range(50)}) == 50
