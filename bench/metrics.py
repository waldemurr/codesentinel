from __future__ import annotations
from collections import defaultdict
from sentinel.contracts import Finding


def evaluate(findings: list[Finding], truth: list[dict], n_files: int, min_conf: float = 0.0, skip_status=("fp", "suppressed")) -> dict:
    sec = {(t["path"], t["line"]): t for t in truth if t["is_secret"]}
    decoy = {(t["path"], t["line"]) for t in truth if not t["is_secret"]}
    hit: set[tuple[str, int]] = set()
    fp = 0
    for f in findings:
        if f.status in skip_status or "judge_safe" in f.priority_reason or f.confidence < min_conf or f.data_class != "secret":
            continue
        locs = {(l.file_path, l.line_start) for l in f.locations}
        m = locs & set(sec)
        hit |= m
        if not m:
            fp += 1
    per = defaultdict(lambda: [0, 0])
    for k, t in sec.items():
        per[t["klass"]][1] += 1
        per[t["klass"]][0] += k in hit
    tp = len(hit)
    return {
        "recall": tp / max(1, len(sec)), "precision": tp / max(1, tp + fp), "tp": tp, "fp": fp, "fn": len(sec) - tp,
        "fp_per_1k_files": fp / max(1, n_files) * 1000, "n_files": n_files,
        "recall_by_class": {k: v[0] / v[1] for k, v in per.items()},
        "decoys": len(decoy),
    }
