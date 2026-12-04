"""Data contracts (Finding v2). Raw secret values live only in Candidate, in memory."""
from __future__ import annotations
from typing import Literal
from pydantic import BaseModel, Field

Tier = Literal["T1a", "T1b", "T1c", "T2", "T3", "OSV"]
Status = Literal["open", "needs_review", "triaged", "fp", "tp", "fixed", "suppressed"]
Priority = Literal["P0", "P1", "P2", "P3"]
DataClass = Literal["secret", "pii", "proprietary", "trade_secret", "vulnerability", "malicious_package"]


class Location(BaseModel):
    file_path: str
    line_start: int | None = None
    line_end: int | None = None
    is_test: bool = False
    is_config: bool = False


class SuggestedAction(BaseModel):
    action: Literal["block", "redact", "warn", "ignore", "upgrade"]
    target_version: str | None = None
    rationale: str = ""


class Candidate(BaseModel):
    """What an adapter returns. `raw` is the secret value and must never be persisted or logged."""
    source_tool: str
    rule_id: str
    path: str
    line: int
    raw: str = Field(repr=False)
    tier: Tier
    confidence: float
    data_class: DataClass = "secret"
    entropy: float | None = None
    checksum_ok: bool = False


class Finding(BaseModel):
    finding_id: str
    fingerprint: str
    source_tool: str
    rule_id: str
    kind: Literal["content", "dependency", "malicious_package"]
    data_class: DataClass
    tier: Tier
    confidence: float
    status: Status = "open"
    priority: Priority = "P3"
    priority_reason: list[str] = []
    locations: list[Location] = []
    span_redacted: str | None = None
    features: dict[str, str | int | float | bool] = {}
    evidence: str = ""
    suggested_action: SuggestedAction | None = None
    # dependency-only
    package: str | None = None
    version: str | None = None
    ecosystem: str | None = None
    cve_id: str | None = None
    advisory_id: str | None = None
    cvss: float | None = None
    cvss_estimated: bool = False
    fixed_version: str | None = None
    kev_listed: bool = False
    is_dev: bool = False
    first_seen_commit: str | None = None


class Verdict(BaseModel):
    verdict: Literal["leak", "safe", "uncertain"] = "uncertain"
    data_class: Literal["secret", "pii", "proprietary", "trade_secret", "none"] = "none"
    reason: str = ""
    suggested_action: Literal["block", "redact", "warn", "ignore"] = "warn"


class IntakeReport(BaseModel):
    """Separate artifact from Delta 01 §6C; rendered at the top of the HTML report.
    Rejections produce only this — never Findings."""
    archive_name: str
    archive_sha256: str
    rejected: bool
    reject_reason: str | None         # rule id from the delta limits table
    files_total: int
    files_scanned: int
    files_skipped_oversize: int
    symlinks_seen: int
    nested_archives: int
    truncated: bool
    judge_calls: int                  # vs max_judge_calls_per_scan
    timings_s: dict[str, float]
