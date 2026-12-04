"""Offline-first OSV adapter + fail-loud feeds (Q-005, Q-016) and CLI wiring."""
import json, os, stat, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel import kev  # noqa: E402
from sentinel.adapters import osv  # noqa: E402

OSV_JSON = json.dumps({"results": [{"source": {"path": "requirements.txt"}, "packages": [
    {"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"}, "vulnerabilities": [
        {"id": "GHSA-x", "aliases": ["CVE-2026-0002"], "summary": "s",
         "database_specific": {"severity": "HIGH"},
         "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}]}]}]})


@pytest.fixture()
def fake_scanner(tmp_path):
    """A stub osv-scanner binary that records argv and prints a minimal OSV report."""
    log = tmp_path / "argv.log"
    script = tmp_path / "fake-osv-scanner"
    script.write_text(f'#!/bin/sh\necho "$@" >> {log}\ncat <<\'JSON\'\n{OSV_JSON}\nJSON\n')
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script, log


def test_build_cmd_offline_appends_flag():
    cmd = osv.build_cmd("/repo", "osv-scanner", ["--config", "c.toml"], offline=True)
    assert cmd == ["osv-scanner", "scan", "source", "-r", "/repo", "--format", "json",
                   "--offline", "--config", "c.toml"]
    assert "--offline" not in osv.build_cmd("/repo", offline=False)


def test_scan_offline_fails_loudly_without_mirror(tmp_path, fake_scanner):
    script, _ = fake_scanner
    with pytest.raises(FileNotFoundError, match="refusing a remote fetch"):
        osv.scan(str(tmp_path), binary=str(script), feeds_dir=str(tmp_path / "nope"))


def test_scan_offline_runs_against_mirror_and_never_contacts_remote(tmp_path, fake_scanner):
    script, log = fake_scanner
    feeds = tmp_path / "feeds"
    (feeds / "osv").mkdir(parents=True)
    (feeds / "manifest.json").write_text('{"schema": "sentinel-feeds-1", "files": {}}')
    fs = osv.scan(str(tmp_path), binary=str(script), feeds_dir=str(feeds))
    assert fs[0].cve_id == "CVE-2026-0002" and fs[0].fixed_version == "4.17.21"
    argv = log.read_text()
    assert "--offline" in argv
    assert not any("osv-vulnerabilities" in a or "api.osv.dev" in a for a in argv.split())


def test_kev_load_fails_loudly_on_missing_mirror(tmp_path):
    with pytest.raises(FileNotFoundError, match="local KEV feed missing"):
        kev.load(tmp_path / "absent.json")


def test_kev_load_reads_mirror(tmp_path):
    p = tmp_path / "kev.json"
    p.write_text('{"vulnerabilities": [{"cveID": "CVE-2026-0001"}, {"cveID": "CVE-2026-0003"}]}')
    assert kev.load(p) == {"CVE-2026-0001", "CVE-2026-0003"}
