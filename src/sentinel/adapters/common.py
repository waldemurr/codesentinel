from __future__ import annotations
from ..features import github_checksum_ok, pem_complete, shannon, KNOWN_PREFIXES
from ..contracts import Candidate


def classify(source_tool: str, rule_id: str, path: str, line: int, raw: str, full_match: str = "") -> Candidate:
    """Map a raw hit to a T1 tier. T1a needs independent validation (checksum / structure)."""
    ent = shannon(raw)
    if github_checksum_ok(raw) or pem_complete(full_match or raw):
        tier, conf, ok = "T1a", 1.0, True
    elif any(raw.startswith(p) for p in KNOWN_PREFIXES if p not in ("-----BEGIN", "eyJ")):
        tier, conf, ok = "T1b", 0.85, False
    elif "generic" in rule_id.lower() or ent < 3.5:
        tier, conf, ok = "T1c", round(min(0.6, 0.3 + ent / 20), 2), False
    else:
        tier, conf, ok = "T1b", 0.7, False
    return Candidate(source_tool=source_tool, rule_id=rule_id, path=path, line=line, raw=raw,
                     tier=tier, confidence=conf, entropy=round(ent, 2), checksum_ok=ok)
