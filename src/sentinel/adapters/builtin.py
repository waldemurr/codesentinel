"""Tiny regex scanner so the pipeline and benchmarks run with no external binary.
NOT a replacement for Betterleaks/Gitleaks: it exists as a smoke-test reference and a floor in benchmarks."""
from __future__ import annotations
import re
from pathlib import Path
from ..contracts import Candidate
from .common import classify

RULES = [
    ("aws-access-key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36})\b")),
    ("stripe-live", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")),
    ("slack-token", re.compile(r"\b(xox[bp]-[0-9A-Za-z-]{20,})\b")),
    ("generic-secret", re.compile(r"(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[\"']([^\"'\s]{8,})[\"']")),
]
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}


def scan(root: str) -> list[Candidate]:
    out: list[Candidate] = []
    base = Path(root)
    for p in base.rglob("*"):
        if p.is_symlink():
            continue                       # intake policy: links are recorded, never traversed
        if not p.is_file() or SKIP_DIRS & set(p.parts) or p.stat().st_size > 2_000_000:
            continue
        try:
            text = p.read_text(errors="strict")
        except (UnicodeDecodeError, OSError):
            continue
        rel = str(p.relative_to(base))
        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            for rid, rx in RULES:
                for m in rx.finditer(line):
                    out.append(classify("builtin", rid, rel, i, m.group(1), line))
        for m in re.finditer(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", text):
            line_no = text.count("\n", 0, m.start()) + 1
            out.append(classify("builtin", "private-key", rel, line_no, m.group(0), m.group(0)))
    return out
