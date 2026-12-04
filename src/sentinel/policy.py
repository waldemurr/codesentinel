from __future__ import annotations
import yaml
from .contracts import Finding

DEFAULT = {"P0": {"main": "block", "feature": "block"}, "P1": {"main": "block", "feature": "warn"},
           "P2": {"main": "warn", "feature": "warn"}, "P3": {"main": "report", "feature": "report"}}


def load(path: str | None) -> dict:
    if not path:
        return DEFAULT
    with open(path) as fh:
        return {**DEFAULT, **(yaml.safe_load(fh) or {})}


def decide(findings: list[Finding], policy: dict, branch: str = "feature") -> tuple[int, dict[str, int]]:
    counts: dict[str, int] = {}
    block = False
    for f in findings:
        if f.status in ("suppressed", "fp"):
            continue
        act = policy[f.priority]["main" if branch == "main" else "feature"]
        counts[act] = counts.get(act, 0) + 1
        block |= act == "block"
    return (1 if block else 0), counts
