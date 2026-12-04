"""CISA KEV enrichment from a local mirror (JSON feed saved by scripts/fetch_feeds.py)."""
from __future__ import annotations
import json, os
from .contracts import Finding


def load(path: str) -> set[str]:
    if not os.path.exists(path):
        return set()
    with open(path) as fh:
        return {v["cveID"] for v in json.load(fh).get("vulnerabilities", [])}


def enrich(findings: list[Finding], kev: set[str]) -> None:
    for f in findings:
        if f.kind == "dependency" and f.cve_id in kev:
            f.kev_listed = True
