"""Mirror OSV + CISA KEV + EPSS into ./feeds/ for fully offline dependency enrichment.

Delta day 5 (hard requirement): the update box runs this script; the scan box reads only the
local mirror, and a feed-fetch attempt from inside a scan fails loudly (never falls back to
remote). Every mirrored file is recorded in feeds/manifest.json with its sha256, size, source
URL and fetch time; `--verify` re-checks the hashes offline (update-box -> signed-bundle ->
scan-box import verifies the same manifest, hashes verified by B12).

Usage:
    python scripts/fetch_feeds.py                       # mirror everything (needs network)
    python scripts/fetch_feeds.py --ecosystems npm,PyPI # subset of OSV ecosystems
    python scripts/fetch_feeds.py --verify              # offline: check hashes vs manifest
"""
from __future__ import annotations
import argparse, datetime, hashlib, json, shutil, sys, urllib.request
from pathlib import Path

# OSV ecosystem names for the five day-1 dependency ecosystems (delta §3: requirements/poetry,
# go.mod/go.sum, package-lock.json, composer.lock, Cargo.lock). C++ (vcpkg/Conan) is verified
# separately at pinning time; CMake FetchContent is covered by nothing until weeks 19-22.
DEFAULT_ECOSYSTEMS = ["npm", "PyPI", "Go", "crates.io", "Packagist"]

SOURCES = {
    "kev.json": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "epss_scores-current.csv.gz": "https://epss.cyentia.com/epss_scores-current.csv.gz",
}


def osv_url(ecosystem: str) -> str:
    """Per-ecosystem OSV export; same bucket osv-scanner downloads its local DB from."""
    return f"https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url: str, dest: Path, timeout_s: int = 120) -> int:
    """Download url to dest atomically (tmp file + rename); returns bytes written."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as r, open(tmp, "wb") as out:
            shutil.copyfileobj(r, out)
        tmp.replace(dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest.stat().st_size


def build_sources(ecosystems: list[str]) -> dict[str, str]:
    """relpath under feeds/ -> URL."""
    sources = {name: url for name, url in SOURCES.items()}
    for eco in ecosystems:
        sources[f"osv/{eco}.zip"] = osv_url(eco)
    return sources


def mirror(out_dir: Path, ecosystems: list[str], timeout_s: int = 120) -> dict:
    """Fetch all feeds into out_dir and write manifest.json. Returns the manifest."""
    manifest: dict = {
        "schema": "sentinel-feeds-1",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "files": {},
    }
    for rel, url in build_sources(ecosystems).items():
        dest = out_dir / rel
        print(f"fetching {rel} <- {url}")
        size = fetch(url, dest, timeout_s)
        manifest["files"][rel] = {
            "sha256": sha256_file(dest),
            "bytes": size,
            "url": url,
            "fetched_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"manifest -> {out_dir / 'manifest.json'} ({len(manifest['files'])} files)")
    return manifest


def verify(out_dir: Path) -> tuple[bool, list[str]]:
    """Offline hash check of every manifest entry. No network, ever."""
    mpath = out_dir / "manifest.json"
    if not mpath.exists():
        return False, [f"{mpath}: manifest missing — run fetch_feeds.py on the update box first"]
    problems: list[str] = []
    manifest = json.loads(mpath.read_text())
    for rel, meta in sorted(manifest.get("files", {}).items()):
        p = out_dir / rel
        if not p.exists():
            problems.append(f"{rel}: missing")
            continue
        got = sha256_file(p)
        if got != meta.get("sha256"):
            problems.append(f"{rel}: sha256 mismatch (manifest {meta.get('sha256')}, got {got})")
    if not manifest.get("files"):
        problems.append("manifest lists no files")
    return (not problems), problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="feeds", help="mirror directory (default ./feeds)")
    ap.add_argument("--ecosystems", default=",".join(DEFAULT_ECOSYSTEMS),
                    help="comma-separated OSV ecosystems (default: %(default)s)")
    ap.add_argument("--verify", action="store_true", help="offline: verify hashes against the manifest")
    ap.add_argument("--timeout", type=int, default=120, help="per-file fetch timeout in seconds")
    a = ap.parse_args()
    out_dir = Path(a.out)
    if a.verify:
        ok, problems = verify(out_dir)
        for p in problems:
            print(f"FAIL {p}", file=sys.stderr)
        print("feeds ok" if ok else f"{len(problems)} problem(s)", file=sys.stderr)
        return 0 if ok else 1
    mirror(out_dir, [e.strip() for e in a.ecosystems.split(",") if e.strip()], a.timeout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
