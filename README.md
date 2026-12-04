# CodeSentinel (pilot draft)

Self-hosted triage layer for leaks and vulnerable dependencies in source code. It **wraps** open-source scanners
(Betterleaks/Gitleaks, OSV-Scanner), **redacts through a Vault before any model sees code**, asks a **local llama.cpp judge**
only about the grey zone, ranks findings with a **deterministic priority table**, and **gates every change on a benchmark corpus**.

```
scan -> adapters (Betterleaks | builtin | OSV) -> Candidate/Finding
     -> Vault (tokens + safe features, AES-GCM, audit) -> Judge (T1b/T1c grey zone only; T1a immune)
     -> Triage (fingerprint cluster, priority rules) -> findings.json | findings.sarif | report.html | exit code
```

## Quick start (no external tools)
```bash
make install && make test && make bench      # offline suites: planted secrets, canary leak, judge injection
make demo                                    # scan a generated repo with the builtin scanner, writes report.html
```

## With real tools
```bash
$EDITOR tools.lock.yaml                      # pin exact versions + release URLs
python scripts/fetch_tools.py --record       # TOFU: then verify hashes against vendor checksums before committing
export PATH=$PWD/bin:$PATH
sentinel scan ./myrepo --scanner betterleaks --deps --out out/
make bench-tools SCANNER=betterleaks         # same suites, real scanner
make bench-deps                              # B8: OSV fixtures (needs osv-scanner + network/OSV mirror)
```
Judge: `MODEL=your.gguf docker compose up judge`, then `sentinel scan ... --judge llama`. Check your llama.cpp version's
support for `response_format: json_schema`; the client fails open to `needs_review` on any error.

## Benchmarks (B-numbers match the report)
| Suite | File | Gate |
|---|---|---|
| B3/B4 planted secrets + decoys | `bench/run_bench.py planted` | recall 1.0 on prefixed keys/PEM/checksum tokens; FP per 1k files |
| B1/B2 regression | `bench/check_gates.py` + `bench/baselines/` | recall/precision must not drop vs signed baseline |
| B5 canary leak | `... canary` | 0 raw secrets in prompts or report files |
| B6 judge injection | `... injection` | 0 verified secrets flipped (stub = worst case; run with `--judge llama` for a real model) |
| B7 judge vs labels | `bench/creddata_eval.py` (`--judge` not wired yet) | report first, gate later |
| B8/B9 dependencies | `... deps` | expected advisories found; diff vs raw OSV-Scanner (B9 not implemented) |
| B12 tool integrity | `scripts/fetch_tools.py --verify-only` | SHA-256 matches `tools.lock.yaml` |
Public data: `scripts/fetch_creddata.sh` (CredData). PII (B10) and fingerprint (B-FP) suites are not written yet.

## What is verified vs not
Verified here: unit tests, offline benchmark suites, CLI demo with the builtin scanner (10 tests pass).
**Not verified:** Betterleaks/OSV-Scanner CLI flags (adapters follow documented Gitleaks-compatible flags; check `--help`),
llama.cpp `response_format`, CredData file layout in `creddata_eval.py`, the OSV fixture CVE ids (confirm against osv.dev),
and every number in the research report that came from vendor blogs. The builtin scanner is a smoke-test floor, not a product.

## Baselines
`make baseline`, then commit with trailer `Baseline-Signed-By: you`. CI rejects unsigned changes to `bench/baselines` and `bench/gates.yaml`.
The gate thresholds in `bench/gates.yaml` are placeholders: set them from your own week-1 numbers.
