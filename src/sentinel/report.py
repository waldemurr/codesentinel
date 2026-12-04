"""Primary HTML report (delta §3/§6B, Q-013): self-contained, opens offline, embeds the
IntakeReport at the top and per-finding token + location + safe-features detail. SARIF and
JSON stay secondary artifacts. No external resource, no JS (details/summary only), and no
raw secret value ever reaches this module — spans arrive already redacted, tokens are the
vault's WORKING_* references (restore is role-gated and audited).

Q-022: the dependency-coverage section never silently shows an empty dep area — ecosystems
with manifests are listed, and C/C++ trees carry the explicit delta §3 notice.
"""
from __future__ import annotations
import html, json, re
from pathlib import Path
from .contracts import Finding, IntakeReport

LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note"}
TOKEN_RX = re.compile(r"WORKING_[A-Za-z0-9_]+")

CSS = """body{font:14px/1.45 system-ui,sans-serif;margin:2rem;max-width:1200px;color:#1a1a1a}
h1{font-size:1.5rem}h2{font-size:1.1rem;margin-top:1.5rem}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 8px;vertical-align:top;text-align:left}
pre{margin:0;white-space:pre-wrap;word-break:break-all}
code{background:#f4f4f4;padding:1px 4px;word-break:break-all}
section{margin:1rem 0;padding:.75rem 1rem;border:1px solid #ddd;border-radius:6px;background:#fafafa}
.notice{border-color:#c90;background:#fff8e6}
.rejected{border-color:#b00;background:#ffecec}
details{margin:2px 0}details>summary{cursor:pointer;color:#0055aa}
.kv td:first-child{font-weight:600;white-space:nowrap}
.chip{display:inline-block;background:#eef;padding:0 6px;margin:0 2px;border-radius:8px;font-size:12px}"""


def _intake_html(rep: IntakeReport | None) -> str:
    """IntakeReport rendered at the top of the report (delta §6C/§6B day 10)."""
    if rep is None:
        return ""
    badge = (f"<b style='color:#b00'>REJECTED: {html.escape(str(rep.reject_reason))}</b>" if rep.rejected
             else "<b style='color:#070'>accepted</b>")
    rows = (f"archive: {html.escape(rep.archive_name)} · sha256 <code>{html.escape(rep.archive_sha256[:16])}…</code> · "
            f"{badge}<br>files total/scanned/skipped-oversize: {rep.files_total}/{rep.files_scanned}/"
            f"{rep.files_skipped_oversize} · symlinks seen: {rep.symlinks_seen} · nested archives: "
            f"{rep.nested_archives} · truncated: {rep.truncated} · judge calls: {rep.judge_calls} · "
            f"timings: {html.escape(json.dumps(rep.timings_s, sort_keys=True))}")
    cls = " class='rejected'" if rep.rejected else ""
    return f"<section{cls}><h2>Intake report</h2><p>{rows}</p></section>"


def _dep_html(coverage: dict | None, findings: list[Finding]) -> str:
    """Dependency coverage (Q-022): manifests found, dep findings per ecosystem, and the
    explicit C++ notice. An empty dep section is never silent."""
    if coverage is None:
        return ""
    ecos: dict[str, int] = {}
    for f in findings:
        if f.kind in ("dependency", "malicious_package") and f.ecosystem:
            ecos[f.ecosystem] = ecos.get(f.ecosystem, 0) + 1
    detected = coverage.get("ecosystems") or []
    per_eco = ", ".join(f"{k}: {v}" for k, v in sorted(ecos.items())) or "none"
    lines = [f"dependency manifests detected: <b>{html.escape(', '.join(detected) or 'none')}</b>",
             f"· dependency findings: <b>{sum(ecos.values())}</b> ({html.escape(per_eco)}"]
    notes = []
    if not coverage.get("deps_requested", True):
        notes.append("dependency scanning was not requested for this run (no --deps flag)")
    if not detected:
        notes.append("no lockfile/manifest found — dependency scanning had nothing to parse")
    if coverage.get("cpp"):
        notes.append("<b>Dependency coverage: not available for C++/CMake ecosystems</b> "
                     "(CMake FetchContent is vendored at configure time, no lockfile). "
                     "Secrets and PII scanning were performed.")
    if not notes and detected:
        notes.append("all detected ecosystems are covered by the OSV mirror")
    body = " · ".join(lines) + "." + ("".join(f"<br>⚠ {n}" for n in notes))
    cls = " class='notice'" if coverage.get("cpp") or not detected or not coverage.get("deps_requested", True) else ""
    return f"<section{cls}><h2>Dependency coverage</h2><p>{body}</p></section>"


def _detail_html(f: Finding) -> str:
    """Expandable per-finding detail: vault token(s), every location, safe features,
    priority reasons; dependency findings show package/CVE data instead of features."""
    rows: list[tuple[str, str]] = []
    tokens = sorted(set(TOKEN_RX.findall(f.span_redacted or "")))
    if tokens:
        rows.append(("token(s) (redacted)", " ".join(f"<code>{html.escape(t)}</code>" for t in tokens)))
    for l in f.locations:
        marks = " ".join(c for c, on in (("test", l.is_test), ("config", l.is_config)) if on)
        rows.append(("location", f"{html.escape(l.file_path)}:{l.line_start or 1}"
                     + (f" <span class='chip'>{marks}</span>" if marks else "")))
    if f.kind in ("dependency", "malicious_package"):
        for k in ("package", "version", "ecosystem", "cve_id", "advisory_id", "cvss",
                  "fixed_version", "kev_listed", "is_dev"):
            v = getattr(f, k, None)
            if v is not None:
                rows.append((k, html.escape(str(v))))
    else:
        for k, v in sorted(f.features.items()):
            rows.append((f"feature {html.escape(k)}", html.escape(str(v))))
    if f.priority_reason:
        rows.append(("priority reasons", " ".join(f"<span class='chip'>{html.escape(r)}</span>"
                                                  for r in f.priority_reason)))
    body = "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in rows)
    return (f"<details><summary>token · locations · safe features</summary>"
            f"<table class='kv'>{body}</table></details>")


def write_all(findings: list[Finding], out: str, intake: IntakeReport | None = None,
              dep_coverage: dict | None = None) -> None:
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
    rows = "".join(
        f"<tr><td>{f.priority}</td><td>{html.escape(f.rule_id)}</td><td>{f.tier}</td><td>{f.confidence:.2f}</td>"
        f"<td>{len(f.locations)}</td><td><pre>{html.escape(f.span_redacted or '')}</pre></td>"
        f"<td>{html.escape(f.evidence)}</td></tr>"
        f"<tr><td colspan='7'>{_detail_html(f)}</td></tr>" for f in findings)
    (d / "report.html").write_text(
        "<!doctype html><html lang='en'><head><meta charset='utf-8'><title>CodeSentinel report</title>"
        f"<style>{CSS}</style></head><body>"
        "<h1>CodeSentinel report</h1>"
        f"<p>{len(findings)} findings. Spans are redacted; <code>WORKING_*</code> tokens are vault references — "
        "restoring plaintext requires the analyst role and is audited.</p>"
        f"{_intake_html(intake)}{_dep_html(dep_coverage, findings)}"
        "<h2>Findings</h2>"
        "<table><tr><th>P</th><th>Rule</th><th>Tier</th><th>Conf</th><th>Locs</th><th>Redacted span</th>"
        f"<th>Evidence</th></tr>{rows}</table></body></html>")
