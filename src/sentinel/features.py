"""Safe features: what the judge may learn about a secret without seeing it."""
from __future__ import annotations
import math, re, zlib

KNOWN_PREFIXES = {
    "AKIA": "aws_access_key", "ASIA": "aws_temp_key", "ghp_": "github_pat", "gho_": "github_oauth",
    "ghs_": "github_server", "github_pat_": "github_fine_grained", "sk_live_": "stripe_live",
    "sk_test_": "stripe_test", "xoxb-": "slack_bot", "xoxp-": "slack_user", "AIza": "google_api",
    "-----BEGIN": "pem_block", "eyJ": "jwt_like",
}
PLACEHOLDER = re.compile(
    r"(your[_-]?|change[_-]?me|example|placeholder|dummy|sample|test[_-]?key|xxxx|\*{4,}|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\})",
    re.I,
)
VAR_NAME = re.compile(r"([A-Za-z_][A-Za-z0-9_.\-]{0,40})\s*[:=]\s*[\"']?[^\s\"']*$")
B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def charset(s: str) -> str:
    kinds = []
    if re.search(r"[a-z]", s): kinds.append("lower")
    if re.search(r"[A-Z]", s): kinds.append("upper")
    if re.search(r"\d", s): kinds.append("digit")
    if re.search(r"[^A-Za-z0-9]", s): kinds.append("symbol")
    return "+".join(kinds) or "empty"


def github_checksum_ok(tok: str) -> bool:
    """GitHub classic tokens: prefix_ + 30 random chars + 6-char base62(crc32(random))."""
    m = re.fullmatch(r"(gh[pousr])_([A-Za-z0-9]{30})([A-Za-z0-9]{6})", tok)
    if not m:
        return False
    n, out = zlib.crc32(m.group(2).encode()), ""
    while n:
        n, r = divmod(n, 62)
        out = B62[r] + out
    return out.rjust(6, "0") == m.group(3)


def pem_complete(text: str) -> bool:
    return bool(re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{40,}-----END [A-Z ]*PRIVATE KEY-----", text))


def make_github_token(random30: str, prefix: str = "ghp") -> str:
    n, out = zlib.crc32(random30.encode()), ""
    while n:
        n, r = divmod(n, 62)
        out = B62[r] + out
    return f"{prefix}_{random30}{out.rjust(6, '0')}"


def extract(raw: str, line: str, checksum_ok: bool) -> dict[str, str | int | float | bool]:
    prefix = next((v for k, v in KNOWN_PREFIXES.items() if raw.startswith(k)), "none")
    vm = VAR_NAME.search(line.split(raw)[0] + "x") if raw in line else None
    e = shannon(raw)
    return {
        "prefix_class": prefix,
        "length": len(raw),
        "charset": charset(raw),
        "entropy_bucket": "high" if e > 4.2 else "mid" if e > 3.2 else "low",
        "checksum_ok": checksum_ok,
        "var_name": (vm.group(1) if vm else "unknown")[:40],
        "is_placeholder_like": bool(PLACEHOLDER.search(raw) or PLACEHOLDER.search(line)),
    }
