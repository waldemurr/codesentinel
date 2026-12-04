"""Compare bench/results/*.json against gates.yaml and baselines; print a Markdown table; exit 1 on failure."""
from __future__ import annotations
import json, sys
from pathlib import Path
import yaml
B = Path(__file__).resolve().parent


def main() -> int:
    gates, rows, fail = yaml.safe_load((B / "gates.yaml").read_text()), [], 0
    for res in sorted((B / "results").glob("*.json")) if (B / "results").exists() else []:
        data = json.loads(res.read_text())
        key = next((g for g in gates if res.stem == g.replace("{scanner}", data.get("scanner", "builtin")) or
                    (g.endswith("{scanner}") and res.stem.startswith(g[:-9]))), None)
        if not key:
            continue
        base_p = B / "baselines" / res.name
        base = json.loads(base_p.read_text()) if base_p.exists() else None
        for metric, rule in gates[key].items():
            if metric.startswith("regression_"):
                m = metric.split("_", 1)[1]
                if not base:
                    rows.append((res.stem, metric, "no baseline", "skipped", "-")); continue
                drop = base.get(m, 0) - data.get(m, 0)
                ok = drop <= rule["max_drop"]
                rows.append((res.stem, metric, f"{data.get(m, 0):.3f} (base {base.get(m, 0):.3f})", f"drop <= {rule['max_drop']}", "PASS" if ok else "FAIL"))
            else:
                v = data.get(metric)
                if v is None:
                    rows.append((res.stem, metric, "missing", str(rule), "FAIL")); fail += 1; continue
                ok = v >= rule.get("min", float("-inf")) and v <= rule.get("max", float("inf"))
                rows.append((res.stem, metric, f"{v:.3f}" if isinstance(v, float) else str(v), str(rule), "PASS" if ok else "FAIL"))
            fail += rows[-1][-1] == "FAIL"
    md = "| result | metric | value | rule | status |\n|---|---|---|---|---|\n" + "\n".join("| " + " | ".join(r) + " |" for r in rows)
    (B / "results").mkdir(exist_ok=True)
    (B / "results" / "report.md").write_text(md + "\n")
    print(md)
    return 1 if fail else 0


if __name__ == "__main__":
    sys.exit(main())
