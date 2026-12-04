"""Evaluate a scanner on CredData. UNTESTED against the real dataset layout: check meta/*.csv columns
(FilePath, LineStart, GroundTruth) and the data/ directory after running scripts/fetch_creddata.sh.
Ground truth 'T' counts as a secret; 'F' and 'X' (template) do not. Writes bench/results/creddata-<scanner>.json."""
from __future__ import annotations
import argparse, csv, json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from bench import metrics  # noqa: E402
from bench.run_bench import candidates, save  # noqa: E402
from sentinel import pipeline  # noqa: E402
from sentinel.vault import Vault  # noqa: E402
import secrets  # noqa: E402


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--scanner", default="betterleaks"); ap.add_argument("--limit-repos", type=int, default=0)
    ap.add_argument("--holdout-mod", type=int, default=0, help="evaluate only repos whose index %% N == 0 (keep a split you never tune on)")
    a = ap.parse_args()
    cd = ROOT / "bench/.work/CredData"
    truth, repos = [], {}
    for meta in sorted((cd / "meta").glob("*.csv")):
        for row in csv.DictReader(meta.open()):
            path = row["FilePath"]
            repo = path.split("/")[1] if path.count("/") > 1 else path
            repos.setdefault(repo, len(repos))
            truth.append({"path": path, "line": int(row["LineStart"]), "klass": row.get("PredefinedPattern") or row.get("VariableNameType") or "other",
                          "is_secret": row["GroundTruth"] == "T", "_repo": repo})
    keep = {r for r, i in repos.items() if (not a.holdout_mod or i % a.holdout_mod == 0) and (not a.limit_repos or i < a.limit_repos)}
    truth = [t for t in truth if t["_repo"] in keep]
    root = str(cd)
    fs = pipeline.run(root, [c for c in candidates(root, a.scanner) if c.path.split("/")[1] in keep if c.path.count("/") > 1], [],
                      Vault(secrets.token_bytes(32), "cd"), None)
    n_files = len({t["path"] for t in truth})
    res = metrics.evaluate(fs, truth, n_files)
    flat = {**{f"recall_{k}": v for k, v in res.pop("recall_by_class").items()}, **res, "scanner": a.scanner}
    save(f"creddata-{a.scanner}", flat)


if __name__ == "__main__":
    main()
