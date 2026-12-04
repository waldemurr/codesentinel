"""Adapter for Betterleaks / Gitleaks (Betterleaks advertises a drop-in compatible CLI and JSON report).
Binary and args are configurable because flags may differ by version: check `betterleaks --help`."""
from __future__ import annotations
import json, subprocess, tempfile, os
from ..contracts import Candidate
from .common import classify


def parse_report(items: list[dict], source_tool: str = "betterleaks") -> list[Candidate]:
    out = []
    for it in items:
        raw = it.get("Secret") or it.get("Match") or ""
        if not raw:
            continue
        out.append(classify(source_tool, it.get("RuleID", "unknown"), it.get("File", ""), int(it.get("StartLine", 0)),
                            raw, it.get("Match", "")))
    return out


def scan(root: str, binary: str = "betterleaks", extra_args: list[str] | None = None, timeout_s: int = 600) -> list[Candidate]:
    fd, report = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        cmd = [binary, "dir", root, "--report-format", "json", "--report-path", report, "--no-banner",
               "--exit-code", "0", *(extra_args or [])]
        subprocess.run(cmd, check=True, capture_output=True, timeout=timeout_s)
        with open(report) as fh:
            data = json.load(fh) or []
    finally:
        os.path.exists(report) and os.remove(report)       # report holds raw secrets: delete immediately
    base = os.path.abspath(root)
    cands = parse_report(data, os.path.basename(binary))
    for c in cands:
        c.path = os.path.relpath(c.path, base) if os.path.isabs(c.path) else c.path
    return cands
