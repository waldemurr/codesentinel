from __future__ import annotations
import html, json
from pathlib import Path
from .contracts import Finding, IntakeReport

LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}


def _intake_html(rep: IntakeReport | None) -> str:
    """IntakeReport rendered at the top of the report (delta §6C/§6B day 10)."""
    if rep is None:
        return ""
    badge = f"<b style='color:#b00'>REJECTED: {html.escape(str(rep.reject_reason))}</b>" if rep.rejected \
        else "<b style='color:#070'>accepted</b>"
    rows = (f"archive: {html.escape(rep.archive_name)} · sha256 <code>{rep.archive_sha256[:16]}…</code> · "
            f"{badge}<br>files total/scanned/skipped-oversize: {rep.files_total}/{rep.files_scanned}/"
            f"{rep.files_skipped_oversize} · symlinks seen: {rep.symlinks_seen} · nested archives: "
            f"{rep.nested_archives} · truncated: {rep.truncated} · judge calls: {rep.judge_calls} · "
            f"timings: {html.escape(json.dumps(rep.timings_s))}")
    return f"<section><h2>Intake report</h2><p>{rows}</p></section>"


def write_all(findings: list[Finding], out: str, intake: IntakeReport | None = None) -> None:
    d = Path(out); d.mkdir(parents=True, exist_ok=True)
    payload = {"intake": intake.model_dump() if intake else None,
               "findings": [f.model_dump() for f in findings]}
    (d / "findings.json").write_text(json.dumps(payload, indent=2))
    sarif = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": "codesentinel", "rules": [{"id": r} for r in sorted({f.rule_id for f in findings})]}},
        "results": [{"ruleId": f.rule_id, "level": LEVEL[f.priority],
                     "message": {"text": f"[{f.priority}] {f.evidence}"},
                     "partialFingerprints": {"codesentinel/v1": f.fingerprint},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": l.file_path},
                                                         "region": {"startLine": l.line_start or 1}}} for l in f.locations[:20]]}
                    for f in findings]}]}
    (d / "findings.sarif").write_text(json.dumps(sarif, indent=2))
    if intake is not None:
        (d / "intake.json").write_text(json.dumps(intake.model_dump(), indent=2))
    rows = "".join(f"<tr><td>{f.priority}</td><td>{html.escape(f.rule_id)}</td><td>{f.tier}</td><td>{f.confidence:.2f}</td>"
                   f"<td>{len(f.locations)}</td><td><pre>{html.escape(f.span_redacted or '')}</pre></td>"
                   f"<td>{html.escape(f.evidence)}</td></tr>" for f in findings)
    (d / "report.html").write_text("<!doctype html><meta charset=utf-8><title>CodeSentinel</title>"
        "<style>body{font:14px system-ui;margin:2rem}td,th{border:1px solid #ccc;padding:4px 8px;vertical-align:top}pre{margin:0}</style>"
        f"<h1>CodeSentinel report</h1><p>{len(findings)} findings. Spans are redacted.</p>"
        f"{_intake_html(intake)}"
        f"<table><tr><th>P</th><th>Rule</th><th>Tier</th><th>Conf</th><th>Locs</th><th>Redacted span</th><th>Evidence</th></tr>{rows}</table>")
