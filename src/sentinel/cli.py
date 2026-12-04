from __future__ import annotations
import argparse, os, secrets, sys
from . import kev as kevmod, pipeline, policy, report
from .adapters import betterleaks, builtin, osv
from .judge import LlamaCppJudge
from .vault import Vault


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser("sentinel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--out", default="sentinel-out")
    s.add_argument("--scanner", choices=["betterleaks", "gitleaks", "builtin"], default="betterleaks")
    s.add_argument("--deps", action="store_true", help="run OSV-Scanner")
    s.add_argument("--judge", choices=["none", "llama"], default="none")
    s.add_argument("--judge-url", default="http://127.0.0.1:8080")
    s.add_argument("--policy")
    s.add_argument("--branch", default="feature")
    s.add_argument("--kev", default="feeds/kev.json", help="local KEV mirror file (feeds/, fail-loud when --deps)")
    a = ap.parse_args(argv)

    key = bytes.fromhex(os.environ["SENTINEL_VAULT_KEY"]) if "SENTINEL_VAULT_KEY" in os.environ else secrets.token_bytes(32)
    vault = Vault(key, scan_id=secrets.token_hex(3), db=os.environ.get("SENTINEL_VAULT_DB", ":memory:"))
    cands = builtin.scan(a.path) if a.scanner == "builtin" else betterleaks.scan(a.path, binary=a.scanner)
    deps = osv.scan(a.path) if a.deps else []          # offline against feeds/; fails loudly without the mirror
    if a.deps:
        kevmod.enrich(deps, kevmod.load(a.kev))
    judge = LlamaCppJudge(a.judge_url) if a.judge == "llama" else None
    findings = pipeline.run(a.path, cands, deps, vault, judge)
    report.write_all(findings, a.out)
    code, counts = policy.decide(findings, policy.load(a.policy), a.branch)
    print(f"{len(findings)} findings -> {a.out}/ ; actions: {counts}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
