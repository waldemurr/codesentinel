"""Tests for scripts/fetch_feeds.py: mirror + manifest + offline --verify (Q-004)."""
import hashlib, json, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import fetch_feeds  # noqa: E402


@pytest.fixture()
def mirror_dir(tmp_path):
    """A tiny source tree served via file:// URLs; mirrors the three feed kinds."""
    src = tmp_path / "src"
    (src / "osv").mkdir(parents=True)
    (src / "kev.json").write_text('{"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}')
    (src / "epss_scores-current.csv.gz").write_bytes(b"\x1f\x8b-fake-epss")
    (src / "osv" / "npm.zip").write_bytes(b"PK-fake-osv-npm")
    return src


@pytest.fixture()
def local_sources(mirror_dir, monkeypatch):
    """Point build_sources at the file:// fixtures so mirror() never touches the network."""
    def _build(ecosystems):
        out = {
            "kev.json": (mirror_dir / "kev.json").as_uri(),
            "epss_scores-current.csv.gz": (mirror_dir / "epss_scores-current.csv.gz").as_uri(),
        }
        for eco in ecosystems:
            out[f"osv/{eco}.zip"] = (mirror_dir / "osv" / f"{eco}.zip").as_uri()
        return out
    monkeypatch.setattr(fetch_feeds, "build_sources", _build)


def test_mirror_writes_files_and_manifest_with_hashes(tmp_path, local_sources):
    out = tmp_path / "feeds"
    manifest = fetch_feeds.mirror(out, ["npm"])
    assert (out / "kev.json").read_text().startswith("{")
    assert (out / "epss_scores-current.csv.gz").exists()
    assert (out / "osv" / "npm.zip").exists()
    assert set(manifest["files"]) == {"kev.json", "epss_scores-current.csv.gz", "osv/npm.zip"}
    entry = manifest["files"]["kev.json"]
    assert entry["sha256"] == hashlib.sha256((out / "kev.json").read_bytes()).hexdigest()
    assert entry["bytes"] == (out / "kev.json").stat().st_size
    assert entry["url"].startswith("file://")
    assert "fetched_at" in entry and manifest["schema"] == "sentinel-feeds-1"
    on_disk = json.loads((out / "manifest.json").read_text())
    assert on_disk["files"]["kev.json"]["sha256"] == entry["sha256"]


def test_verify_passes_untouched_mirror_and_fails_on_tamper(tmp_path, local_sources):
    out = tmp_path / "feeds"
    fetch_feeds.mirror(out, ["npm"])
    ok, problems = fetch_feeds.verify(out)
    assert ok and problems == []
    (out / "kev.json").write_text('{"vulnerabilities": [{"cveID": "CVE-2026-9999"}]}')  # tampered
    ok, problems = fetch_feeds.verify(out)
    assert not ok and any("kev.json" in p and "mismatch" in p for p in problems)
    (out / "osv" / "npm.zip").unlink()
    ok, problems = fetch_feeds.verify(out)
    assert not ok and any("missing" in p for p in problems)


def test_verify_without_manifest_fails_loudly(tmp_path):
    ok, problems = fetch_feeds.verify(tmp_path / "empty")
    assert not ok and any("manifest missing" in p for p in problems)


def test_default_ecosystems_cover_five_day1_languages():
    assert set(fetch_feeds.DEFAULT_ECOSYSTEMS) == {"npm", "PyPI", "Go", "crates.io", "Packagist"}
