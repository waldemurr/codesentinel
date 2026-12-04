from __future__ import annotations
import yaml
from .contracts import Finding

DEFAULT = {"P0": {"main": "block", "feature": "block"}, "P1": {"main": "block", "feature": "warn"},
           "P2": {"main": "warn", "feature": "warn"}, "P3": {"main": "report", "feature": "report"}}
ACTIONS = {"block", "warn", "report"}
DEFAULT_MAX_JUDGE_CALLS = 500          # delta §6B: grey-zone overflow is flagged, never dropped


def max_judge_calls(path: str | None) -> int:
    """max_judge_calls_per_scan from a policy file (default 500)."""
    if not path:
        return DEFAULT_MAX_JUDGE_CALLS
    with open(path) as fh:
        user = yaml.safe_load(fh) or {}
    v = user.get("max_judge_calls_per_scan", DEFAULT_MAX_JUDGE_CALLS)
    if not isinstance(v, int) or v < 0:
        raise ValueError("max_judge_calls_per_scan must be a non-negative integer")
    return v


def load(path: str | None) -> dict:
    """Deep-merge a user policy over DEFAULT per priority: a partial user file (e.g. only
    P0.main) must never drop the other branch's action (Q-017). Unknown priorities are
    ignored; known priorities with an unknown action raise — fail loud, don't guess."""
    if not path:
        return DEFAULT
    with open(path) as fh:
        user = yaml.safe_load(fh) or {}
    if not isinstance(user, dict):
        raise ValueError("policy file must be a mapping of priority -> branch -> action")
    merged = {p: {**DEFAULT[p], **(user.get(p) or {})} for p in DEFAULT}
    for p, branches in merged.items():
        for branch, act in branches.items():
            if act not in ACTIONS:
                raise ValueError(f"policy {p}.{branch}: unknown action {act!r} (allowed: {sorted(ACTIONS)})")
    return merged


def decide(findings: list[Finding], policy: dict, branch: str = "feature") -> tuple[int, dict[str, int]]:
    counts: dict[str, int] = {}
    block = False
    for f in findings:
        if f.status in ("suppressed", "fp"):
            continue
        branches = policy.get(f.priority)
        if not branches or branch not in branches:
            raise ValueError(f"policy has no action for {f.priority} on branch {branch!r}")
        act = branches[branch]
        counts[act] = counts.get(act, 0) + 1
        block |= act == "block"
    return (1 if block else 0), counts
