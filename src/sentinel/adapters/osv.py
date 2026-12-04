"""Adapter for OSV-Scanner JSON output. Flags: v2 syntax `osv-scanner scan source -r DIR --format json`.

Offline-first (delta day 5 / B13): by default the adapter runs against the local feed mirror
(./feeds/, built by scripts/fetch_feeds.py) and passes the scanner's offline flag; if the mirror
or its manifest is missing it raises before launching anything — a feed-fetch attempt from inside
a scan fails loudly and never silently falls back to remote. Exact offline flag support of the
pinned osv-scanner version is verified at pinning time (ledger hypothesis, Q-005).
"""
from __future__ import annotations
import json, subprocess, hashlib
from pathlib import Path
from ..contracts import Finding, Location, SuggestedAction

SEV = {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.0, "MEDIUM": 5.0, "LOW": 2.0}


def _fixed(vuln: dict, name: str) -> str | None:
    for a in vuln.get("affected", []):
        if a.get("package", {}).get("name") != name:
            continue
        for r in a.get("ranges", []):
            for ev in r.get("events", []):
                if "fixed" in ev:
                    return ev["fixed"]
    return None


def parse(doc: dict, source_tool: str = "osv-scanner") -> list[Finding]:
    out: list[Finding] = []
    for res in doc.get("results", []):
        path = res.get("source", {}).get("path", "")
        for pk in res.get("packages", []):
            p = pk.get("package", {})
            for v in pk.get("vulnerabilities", []):
                cve = next((a for a in v.get("aliases", []) + [v["id"]] if a.startswith("CVE-")), None)
                sev = (v.get("database_specific") or {}).get("severity", "")
                fixed = _fixed(v, p.get("name", ""))
                mal = v["id"].startswith("MAL-")
                fp = hashlib.sha256(f"{v['id']}|{p.get('ecosystem')}|{p.get('name')}|{p.get('version')}".encode()).hexdigest()[:32]
                out.append(Finding(
                    finding_id=fp[:12], fingerprint=fp, source_tool=source_tool, rule_id=v["id"],
                    kind="malicious_package" if mal else "dependency",
                    data_class="malicious_package" if mal else "vulnerability", tier="OSV", confidence=1.0,
                    locations=[Location(file_path=path)], package=p.get("name"), version=p.get("version"),
                    ecosystem=p.get("ecosystem"), cve_id=cve, advisory_id=v["id"],
                    cvss=SEV.get(str(sev).upper()), cvss_estimated=str(sev).upper() in SEV, fixed_version=fixed,
                    evidence=(v.get("summary") or "")[:200],
                    suggested_action=SuggestedAction(action="upgrade", target_version=fixed,
                                                     rationale=f"fixed in {fixed}" if fixed else "no fixed version listed"),
                ))
    return out


def build_cmd(root: str, binary: str = "osv-scanner", extra_args: list[str] | None = None,
              offline: bool = True) -> list[str]:
    cmd = [binary, "scan", "source", "-r", root, "--format", "json"]
    if offline:
        cmd.append("--offline")
    return [*cmd, *(extra_args or [])]


def require_mirror(feeds_dir: str | Path = "feeds") -> Path:
    """Fail loudly if the local OSV mirror is absent — never fall back to remote."""
    manifest = Path(feeds_dir) / "manifest.json"
    if not manifest.exists():
        raise FileNotFoundError(
            f"local OSV feed manifest missing at {manifest} — run scripts/fetch_feeds.py on the "
            "update box; refusing a remote fetch inside a scan (delta day 5, gate B13)")
    return manifest


def scan(root: str, binary: str = "osv-scanner", extra_args: list[str] | None = None,
         timeout_s: int = 600, offline: bool = True, feeds_dir: str = "feeds") -> list[Finding]:
    if offline:
        require_mirror(feeds_dir)
    cmd = build_cmd(root, binary, extra_args, offline)
    proc = subprocess.run(cmd, capture_output=True, timeout=timeout_s)   # exit 1 = vulns found
    if proc.returncode not in (0, 1):
        raise RuntimeError(proc.stderr.decode()[:500])
    return parse(json.loads(proc.stdout or b"{}"))
