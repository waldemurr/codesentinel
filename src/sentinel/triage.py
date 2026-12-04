"""Triage: fingerprint dedupe, clustering, deterministic priority table. LLM never sets priority."""
from __future__ import annotations
from .contracts import Finding, Priority, SuggestedAction

ORDER = ["P0", "P1", "P2", "P3"]


def priority(f: Finding) -> tuple[Priority, list[str]]:
    in_test = all(l.is_test for l in f.locations) if f.locations else False
    if f.kind == "malicious_package":
        return "P0", ["R01_malicious_package"]
    if f.kind == "dependency":
        if f.kev_listed:
            return "P0", ["R02_kev_listed"]
        base = "P1" if (f.cvss or 0) >= 7 else "P2" if (f.cvss or 0) >= 4 else "P3"
        if f.is_dev or in_test:
            return ORDER[min(ORDER.index(base) + 1, 3)], ["R03_cvss_band", "R04_dev_or_test_downgrade"]  # type: ignore
        return base, ["R03_cvss_band"]  # type: ignore
    if f.data_class == "secret":
        if f.tier == "T1a":
            return ("P2", ["R05_verified_in_test"]) if in_test else ("P0", ["R06_verified_secret"])
        if f.tier == "T1b" or (f.tier == "T3" and f.confidence >= 0.9):
            return ("P3", ["R07_pattern_in_test"]) if in_test else ("P1", ["R08_pattern_secret"])
        return "P3", ["R09_weak_signal"]
    if f.data_class == "pii":
        return ("P3", ["R10_pii_in_test"]) if in_test else ("P1", ["R11_pii_prod"])
    return "P2", ["R12_default"]


TIER_RANK = {"T1a": 0, "T3": 1, "T1b": 2, "T2": 3, "T1c": 4, "OSV": 0}


def cluster(findings: list[Finding]) -> list[Finding]:
    """Same fingerprint -> one finding, many locations; the strongest tier's metadata wins."""
    merged: dict[str, Finding] = {}
    for f in findings:
        cur = merged.get(f.fingerprint)
        if cur is None:
            merged[f.fingerprint] = f
            continue
        have = {(l.file_path, l.line_start) for l in cur.locations}
        extra = [l for l in f.locations if (l.file_path, l.line_start) not in have]
        if TIER_RANK[f.tier] < TIER_RANK[cur.tier]:
            f.locations = cur.locations + extra
            merged[f.fingerprint] = f
        else:
            cur.locations += extra
    return list(merged.values())


def rank(findings: list[Finding]) -> list[Finding]:
    for f in findings:
        p, why = priority(f)
        if f.status == "triaged" and "judge_safe" in f.priority_reason:   # judge says safe: floor to P3, keep audit trail
            p, why = "P3", why + ["R13_judge_safe_floor"]
        f.priority, f.priority_reason = p, f.priority_reason + why
        if f.suggested_action is None and f.data_class == "secret":
            f.suggested_action = SuggestedAction(action="block" if p in ("P0", "P1") else "warn",
                                                 rationale="move to env var or secret manager, rotate, add to .gitignore")
        f.evidence = f.evidence or explain(f)
    return sorted(findings, key=lambda x: (ORDER.index(x.priority), -x.confidence))


def explain(f: Finding) -> str:
    loc = f.locations[0] if f.locations else None
    where = f"{loc.file_path}:{loc.line_start}" if loc and loc.line_start else (loc.file_path if loc else "?")
    if f.kind == "content":
        return (f"{f.rule_id} at {where} ({len(f.locations)} location(s)); tier {f.tier}, confidence {f.confidence:.2f}; "
                f"features: {f.features.get('prefix_class', 'n/a')}, checksum_ok={f.features.get('checksum_ok', False)}.")
    return f"{f.package}@{f.version} ({f.ecosystem}) affected by {f.advisory_id}; fixed in {f.fixed_version or 'n/a'}; KEV={f.kev_listed}."
