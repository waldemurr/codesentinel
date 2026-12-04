"""Download pinned scanner binaries and verify SHA-256 against tools.lock.yaml.
First run with --record writes hashes (trust-on-first-use): verify them against the vendor's published
checksums or attestations (e.g. `gh attestation verify`) BEFORE committing tools.lock.yaml. Reason: a scanner
you run on every repo is a supply-chain target (Trivy 0.69.4-0.69.6 were malicious in March 2026)."""
from __future__ import annotations
import argparse, hashlib, os, stat, sys, urllib.request
from pathlib import Path
import yaml

LOCK = Path(__file__).resolve().parents[1] / "tools.lock.yaml"
BIN = Path(__file__).resolve().parents[1] / "bin"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    h.update(p.read_bytes())
    return h.hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(); ap.add_argument("--record", action="store_true"); ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args()
    lock = yaml.safe_load(LOCK.read_text()); BIN.mkdir(exist_ok=True); bad = 0
    for name, t in lock["tools"].items():
        dest = BIN / name
        if not dest.exists() and not a.verify_only:
            print(f"fetching {name} {t['version']}")
            urllib.request.urlretrieve(t["url"], dest)           # url must be an exact-version release asset
            dest.chmod(dest.stat().st_mode | stat.S_IEXEC)
        if not dest.exists():
            print(f"MISSING {name}"); bad += 1; continue
        got = sha256(dest)
        if a.record:
            t["sha256"] = got
        elif t.get("sha256") != got:
            print(f"HASH MISMATCH {name}: {got}"); bad += 1
    if a.record:
        LOCK.write_text(yaml.safe_dump(lock, sort_keys=False)); print("recorded; now verify against vendor checksums")
    print("tools ok" if not bad else f"{bad} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
