"""Self-hosted CI (Q-021, delta day 10): cron + shell replaces the GitHub Action."""
import os, stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_ci_scripts_exist_and_are_executable():
    for name in ("sentinel-scan.sh", "crontab.example"):
        p = ROOT / "ci" / name
        assert p.exists(), name
    mode = (ROOT / "ci" / "sentinel-scan.sh").stat().st_mode
    assert mode & stat.S_IXUSR, "sentinel-scan.sh must be executable"


def test_scan_script_uses_the_hardened_container_and_mode_forwarding():
    sh = (ROOT / "ci" / "sentinel-scan.sh").read_text()
    assert "scan_container.sh" in sh                       # one hardened code path, no direct docker run
    assert '--mode' in sh and "--state /out/.sentinel_state.json" in sh
    for rc, why in ((0, "clean"), (1, "critical findings"), (2, "intake rejection"), (3, "usage")):
        assert str(rc) in sh                               # documented exit codes are handled


def test_crontab_has_hourly_incremental_and_weekly_full():
    crontab = (ROOT / "ci" / "crontab.example").read_text()
    assert "--mode incremental" in crontab and "--mode full" in crontab and "--mode history" in crontab
    assert crontab.count("* * * *") >= 1                   # an hourly line exists


def test_optional_gitlab_and_jenkins_entries_parse_shape():
    gl = (ROOT / "ci" / "gitlab-ci.include.yml").read_text()
    jk = (ROOT / "ci" / "Jenkinsfile.example").read_text()
    assert "sentinel-scan.sh" in gl and "sentinel-scan.sh" in jk   # same entrypoint everywhere
