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


FIXTURE_BY_ECO = {"PyPI": "requirements.txt", "npm": "package-lock.json", "Go": "go.mod",
                  "crates.io": "Cargo.lock", "Packagist": "composer.lock", "Maven": "pom.xml"}
DEPS = Path(__file__).resolve().parents[1] / "bench" / "fixtures" / "deps"


def test_expected_entries_are_present_in_their_fixtures():
    """Q-019: every expected advisory must exist verbatim in a fixture manifest, so the B8
    recall gate exercises a real parse, never a phantom. Verified live against OSV on
    2026-12-04 (osv-scanner 2.7.1 --online: 9/9)."""
    expected = json.loads((DEPS / "expected.json").read_text())
    assert len(expected) >= 9 and {e["ecosystem"] for e in expected} == set(FIXTURE_BY_ECO)
    for e in expected:
        text = (DEPS / FIXTURE_BY_ECO[e["ecosystem"]]).read_text()
        pkg = e["package"].split("/")[-1].split(":")[-1]      # shortest unique name fragment
        ver = e["version"].lstrip("v")
        # PyPI names are case-insensitive (PyYAML == pyyaml); scanner output is normalized
        assert pkg.lower() in text.lower() and ver in text, (e, FIXTURE_BY_ECO[e["ecosystem"]])


def test_expected_json_is_wellformed():
    for e in json.loads((DEPS / "expected.json").read_text()):
        assert set(e) >= {"package", "version", "cve", "ecosystem"}
        assert e["cve"] is None or e["cve"].startswith("CVE-")
