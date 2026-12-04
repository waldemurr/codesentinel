"""Scan container hardening (Q-002, B13): static checks always run; live docker tests skip
gracefully when no daemon is available."""
import os, shutil, subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text())

docker = shutil.which("docker")
_docker_up = docker is not None and subprocess.run([docker, "info"], capture_output=True).returncode == 0
live = pytest.mark.skipif(not _docker_up, reason="docker daemon unavailable")


def test_scan_service_is_physically_no_network_and_read_only():
    scan = COMPOSE["services"]["scan"]
    assert scan["network_mode"] == "none"                 # B13: no channel exists
    assert scan["read_only"] is True                      # immutable rootfs
    assert "ALL" in scan["cap_drop"]
    assert "no-new-privileges" in scan["security_opt"]
    assert any(t.startswith("/work:") for t in scan["tmpfs"])      # tmpfs scratch only
    assert scan["ulimits"]["core"] == 0                   # core dumps disabled (delta §6B)
    mounts = " ".join(scan["volumes"])
    assert "/in:ro" in mounts                             # input is read-only
    assert "/work/vault.sqlite3" in " ".join(scan["environment"])  # vault on tmpfs, wiped on teardown


def test_judge_service_not_affected_by_scan_profile():
    judge = COMPOSE["services"]["judge"]
    assert judge["network_mode"] == "bridge" and "ports" in judge


def test_scan_container_script_enforces_delta_flags():
    sh = (ROOT / "scripts" / "scan_container.sh").read_text()
    for flag in ("--rm", "--network none", "--read-only", "--cap-drop ALL",
                 "no-new-privileges", "--tmpfs", "--ulimit core=0", "-v \"$IN_DIR\":/in:ro"):
        assert flag in sh, f"missing delta flag in scan_container.sh: {flag}"


def test_dockerfile_installs_strace_and_runs_unprivileged():
    df = (ROOT / "Dockerfile").read_text()
    assert "apt-get install" in df and "strace" in df        # B13 verification tool
    assert "USER scanner" in df                              # non-root scan path
    assert 'ENTRYPOINT ["sentinel"]' in df


def _run_scan(repo: Path, out: Path, extra: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only",
                           "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                           "--tmpfs", f"/work:size=256m,mode=0700,uid={os.getuid()},gid={os.getgid()}", "--ulimit", "core=0",
                           "-v", f"{repo}:/in:ro", "-v", f"{out}:/out",
                           "-e", "SENTINEL_VAULT_DB=/work/vault.sqlite3",
                           "-e", "TMPDIR=/work",
                           "--user", f"{os.getuid()}:{os.getgid()}",
                           "sentinel:scan", "scan", "/in", "--out", "/out/report",
                           "--scanner", "builtin", *extra],
                          capture_output=True, text=True)


@live
@pytest.mark.live_container
def test_container_build_and_smoke_scan(tmp_path):
    """Day-1 done-when: a smoke scan of a plain directory executes inside the no-network container."""
    subprocess.run(["docker", "build", "-t", "sentinel:scan", str(ROOT)], check=True)
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "a.py").write_text('AWS_KEY = "AKIAABCDEFGHIJKLMNOP"\n')
    out = tmp_path / "out"; out.mkdir()   # container runs as the invoking user: owner-matched
    r = _run_scan(repo, out, [])
    assert r.returncode == 0, r.stderr
    assert (out / "report" / "report.html").exists() and (out / "report" / "findings.sarif").exists()


@live
@pytest.mark.live_container
def test_feed_fetch_inside_container_fails_loudly(tmp_path):
    """A deliberate feed-fetch attempt inside a scan fails loudly, never falls back (delta day 5)."""
    subprocess.run(["docker", "build", "-t", "sentinel:scan", str(ROOT)], check=True)
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "requirements.txt").write_text("lodash==4.17.15\n")
    out = tmp_path / "out"; out.mkdir()
    r = _run_scan(repo, out, ["--deps"])
    assert r.returncode != 0
    assert "local OSV feed manifest missing" in (r.stderr + r.stdout)
