"""CISA KEV enrichment from the local mirror (feeds/kev.json, saved by scripts/fetch_feeds.py).

Fails loudly when the mirror is missing: a silent empty set would silently downgrade KEV-listed
deps from P0 to P1. Delta day 5: the scan box reads only local feeds and never fetches remotely.
"""
from __future__ import annotations
import json
from pathlib import Path
from .contracts import Finding


def load(path: str | Path) -> set[str]:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(
            f"local KEV feed missing at {p} — run scripts/fetch_feeds.py on the update box; "
            "refusing to scan with silent KEV degradation (delta day 5)")
    with open(p) as fh:
        return {v["cveID"] for v in json.load(fh).get("vulnerabilities", [])}


def enrich(findings: list[Finding], kev: set[str]) -> None:
    for f in findings:
        if f.kind == "dependency" and f.cve_id in kev:
            f.kev_listed = True
