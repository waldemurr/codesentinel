from __future__ import annotations
import html, json
from pathlib import Path
from .contracts import Finding

LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}


def write_all(findings: list[Finding], out: str) -> None:
    d = Path(out); d.mkdir(parents=True, exist_ok=True)
    (d / "findings.json").write_text(json.dumps([f.model_dump() for f in findings], indent=2))
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "codesentinel", "rules": [{"id": r} for r in sorted({f.rule_id for f in findings})]}},
        "results": [{"ruleId": f.rule_id, "level": LEVEL[f.priority],
                     "message": {"text": f"[{f.priority}] {f.evidence}"},
                     "partialFingerprints": {"codesentinel/v1": f.fingerprint},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": l.file_path},
                                                         "region": {"startLine": l.line_start or 1}}} for l in f.locations[:20]]}
                    for f in findings]}]}
    (d / "findings.sarif").write_text(json.dumps(sarif, indent=2))
    rows = "".join(f"<tr><td>{f.priority}</td><td>{html.escape(f.rule_id)}</td><td>{f.tier}</td><td>{f.confidence:.2f}</td>"
                   f"<td>{len(f.locations)}</td><td><pre>{html.escape(f.span_redacted or '')}</pre></td>"
                   f"<td>{html.escape(f.evidence)}</td></tr>" for f in findings)
    (d / "report.html").write_text("<!doctype html><meta charset=utf-8><title>CodeSentinel</title>"
        "<style>body{font:14px system-ui;margin:2rem}td,th{border:1px solid #ccc;padding:4px 8px;vertical-align:top}pre{margin:0}</style>"
        f"<h1>CodeSentinel report</h1><p>{len(findings)} findings. Spans are redacted.</p>"
        f"<table><tr><th>P</th><th>Rule</th><th>Tier</th><th>Conf</th><th>Locs</th><th>Redacted span</th><th>Evidence</th></tr>{rows}</table>")
