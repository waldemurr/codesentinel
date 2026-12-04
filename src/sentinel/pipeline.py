"""Scan -> redact -> judge grey zone -> triage. Raw secrets exist only inside this function's scope."""
from __future__ import annotations
import hashlib, os, re, time
from pathlib import Path
from .contracts import Candidate, Finding, IntakeReport, Location
from .features import extract
from .judge import Judge, apply_verdict
from .policy import DEFAULT_MAX_JUDGE_CALLS
from .triage import cluster, rank
from .vault import Vault

TEST_RX = re.compile(r"(^|/)(tests?|__tests__|fixtures?|testdata|spec)(/|$)|(_test|\.test|\.spec)\.", re.I)
CONF_RX = re.compile(r"(^|/)(\.env[^/]*|config|conf|deploy|infra|k8s)(/|$)|\.(ya?ml|toml|ini|cfg|env)$", re.I)
GREY = (0.4, 0.9)      # judge band; benchmark B7 decides the final values per class


def _window(lines: list[str], i: int, n: int = 2) -> tuple[int, list[str]]:
    lo = max(0, i - 1 - n)
    return lo, lines[lo:i + n]


def build_findings(root: str, cands: list[Candidate], vault: Vault, judge: Judge | None,
                   grey: tuple[float, float] = GREY,
                   call_counter: dict | None = None) -> list[Finding]:
    by_file: dict[str, list[Candidate]] = {}
    for c in cands:
        by_file.setdefault(c.path, []).append(c)
    findings: list[Finding] = []
    for path, group in by_file.items():
        try:
            lines = (Path(root) / path).read_text(errors="replace").splitlines()
        except OSError:
            lines = []
        all_raw = [c.raw for c in group]
        for c in group:
            line = lines[c.line - 1] if 0 < c.line <= len(lines) else ""
            feats = extract(c.raw, line, c.checksum_ok)
            token = vault.tokenize(c.raw)
            lo, ctx = _window(lines, c.line)
            redacted = "\n".join(vault.redact_line(x, all_raw) for x in ctx)   # scrub every known secret in the window
            fp = hashlib.sha256(f"content|{vault.secret_hash(c.raw)}".encode()).hexdigest()[:32]   # same secret, any rule -> one cluster
            f = Finding(
                finding_id=fp[:12], fingerprint=fp, source_tool=c.source_tool, rule_id=c.rule_id, kind="content",
                data_class=c.data_class, tier=c.tier, confidence=c.confidence, features=feats,
                span_redacted=redacted[:400] or token,
                locations=[Location(file_path=path, line_start=c.line, line_end=c.line,
                                    is_test=bool(TEST_RX.search(path)), is_config=bool(CONF_RX.search(path)))],
            )
            if judge and c.tier != "T1a" and grey[0] <= c.confidence <= grey[1]:
                if call_counter is not None and call_counter.get("calls", 0) >= call_counter.get("max", DEFAULT_MAX_JUDGE_CALLS):
                    f.status = "needs_review"
                    f.priority_reason.append("judge_budget_exhausted")
                    findings.append(f)
                    continue                              # overflow flagged, never silently dropped
                meta = {"path_class": "test" if f.locations[0].is_test else "config" if f.locations[0].is_config else "prod",
                        "language": os.path.splitext(path)[1].lstrip(".") or "none"}
                if call_counter is not None:
                    call_counter["calls"] = call_counter.get("calls", 0) + 1
                t0 = time.time()                       # B11: judge latency measured per call (Q-018)
                verdict = judge.decide(redacted, feats, meta)
                if call_counter is not None:
                    call_counter.setdefault("durations", []).append(time.time() - t0)
                f = apply_verdict(f, verdict)
            findings.append(f)
    return findings


def run(root: str, cands: list[Candidate], dep_findings: list[Finding], vault: Vault, judge: Judge | None,
        intake_report: IntakeReport | None = None, max_judge_calls: int | None = None,
        timings: dict | None = None) -> list[Finding]:
    t0 = time.time()
    counter = {"calls": 0, "max": max_judge_calls or DEFAULT_MAX_JUDGE_CALLS} if judge else None
    fs = build_findings(root, cands, vault, judge, call_counter=counter) + dep_findings
    if intake_report is not None and counter is not None:
        intake_report.judge_calls = counter["calls"]
    ranked = rank(cluster(fs))
    if timings is not None:                            # B11 (Q-018): budgets fail at 2x in gates
        timings["pipeline_s"] = round(time.time() - t0, 3)
        durs = (counter or {}).get("durations") or []
        if durs:
            s = sorted(durs)
            timings["judge_p95_s"] = round(s[min(len(s) - 1, int(0.95 * (len(s) - 1)))], 3)
            timings["judge_mean_s"] = round(sum(durs) / len(durs), 3)
    return ranked
