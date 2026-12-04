# AGENTS.md — CodeSentinel

Guidance for AI coding agents working in this repository. Read this before touching code.

## What this project is

CodeSentinel is a self-hosted triage layer for leaked secrets and vulnerable dependencies.
It **wraps** open-source scanners (Betterleaks/Gitleaks, OSV-Scanner), **redacts code through a
Vault before any model sees it**, asks a **local llama.cpp judge** only about the grey zone,
ranks findings with a **deterministic priority table**, and **gates every change on a benchmark
corpus**.

Pipeline:

```
scan -> adapters (Betterleaks | builtin | OSV) -> Candidate/Finding
     -> Vault (tokens + safe features, AES-GCM, audit) -> Judge (T1b/T1c grey zone only; T1a immune)
     -> Triage (fingerprint cluster, priority rules) -> findings.json | findings.sarif | report.html | exit code
```

## Layout

| Path | Purpose |
|---|---|
| `src/sentinel/` | Core package: `cli.py`, `pipeline.py`, `vault.py`, `judge.py`, `triage.py`, `policy.py`, `features.py`, `contracts.py`, `report.py`, `kev.py`, `intake.py` (hostile-archive intake, delta §5), `content.py` (T2 content subset + excludes + dep-ecosystem detection), `modes.py` (`--mode full\|incremental\|history`), `log_filter.py` (log redaction, Q-003) |
| `src/sentinel/adapters/` | Scanner adapters: `builtin.py` (smoke-test floor), `betterleaks.py`, `osv.py`, `presidio.py` (T2 PII, optional `[pii]` extra), `common.py` |
| `bench/` | Benchmark suites (B3-B6, B8, B11 latency, B14 hostile — B-numbers match the delta), `gates.yaml` thresholds, `baselines/` (signed) |
| `scripts/` | `fetch_tools.py` (TOFU pinning: binaries + image digest + model hash), `fetch_creddata.sh`, `fetch_feeds.py`, `scan_container.sh`, `check_no_network.sh`, `ledger_check.py`, `ledger_edit.py`, `clean_ledger.py`, `check_baseline_signed.sh` |
| `ci/` | Self-hosted CI (delta day 10): `sentinel-scan.sh` entrypoint, `crontab.example` (hourly incremental / weekly full), optional GitLab include + Jenkins step |
| `docs/` | Research report, revision deltas, `quality/ledger.yaml` (quality ledger), `process.md` (finding lifecycle + roles) |
| `tests/` | pytest suites (`test_core.py`, `test_bench.py`, `test_intake.py`, `test_rbac.py`, `test_offline.py`, `test_feeds.py`, `test_pinning.py`, `test_container.py`, `test_log_filter.py`, `test_modes.py`, `test_presidio.py`, `test_report.py`, `test_ci.py`) |
| `tools.lock.yaml` | Pinned scanner versions + SHA-256 (+ `asset_sha256` vendor checksums, llama.cpp digest, model GGUF entry); verify with `python scripts/fetch_tools.py --verify-only` |
| `docker-compose.yml` | llama.cpp judge (CUDA variant pinned by digest, port 127.0.0.1:8080) + hardened `scan` service (network none, read-only, tmpfs, core=0) |

## Commands

```bash
make install          # pip install -e '.[dev]'
make test             # pytest -q
make bench            # offline suites (B3-B6, B11, B14) with builtin scanner + gates
make bench-tools SCANNER=betterleaks   # same suites with a real scanner (needs bin/ on PATH)
make bench-deps       # B8: OSV fixtures (needs osv-scanner + network/OSV mirror)
make baseline         # copy bench/results/*.json to bench/baselines/
make tools            # python scripts/fetch_tools.py
make demo             # scan a generated repo with the builtin scanner
```

Run a single test: `pytest -q tests/test_core.py::test_name`

## Hard rules (do not break)

1. **Never put raw secrets in prompts, reports, or logs.** The Vault redacts tokens before the
   judge sees anything; `log_filter.RedactingFilter` scrubs every log sink. The canary suite (B5)
   asserts 0 raw secrets across prompts, logs, HTML/SARIF/JSON reports, the audit log, encrypted
   vault blobs, post-teardown scratch and any non-loopback socket (delta §4 scope).
   If you add a code path that touches candidate values, route it through the Vault.
2. **T1a findings are immune to the judge.** Only T1b/T1c grey-zone findings may be sent to the
   model. Do not change this policy without a ledger entry.
3. **Judge failures fail open to `needs_review`.** The judge client must never crash the pipeline
   or flip a verified secret to safe on error.
4. **Baselines are signed.** Changes to `bench/baselines/` and `bench/gates.yaml` require a
   `Baseline-Signed-By: <you>` commit trailer. CI rejects unsigned changes.
5. **Tool binaries are pinned.** `tools.lock.yaml` holds exact versions + SHA-256. Never commit
   binaries to `bin/` (it is gitignored). Verify with `python scripts/fetch_tools.py --verify-only`.
6. **The quality ledger is the only shared state between quality agents and humans.**
   `docs/quality/ledger.yaml` is validated by `scripts/ledger_check.py` (also a CI step).
   Findings need a reproduction before `open`; `verified` is set only by the verifier.
   Use `scripts/ledger_edit.py` to edit it (preserves comments and key order).
7. **The builtin scanner is a smoke-test floor, not a product.** Do not treat its results as
   ground truth. Real verification happens with Betterleaks/OSV-Scanner.

## Conventions

- Python >= 3.11, src-layout (`src/sentinel/`), pydantic v2 for contracts.
- Dependencies: `pydantic`, `cryptography`, `pyyaml`, `httpx`. Optional: `presidio` (PII), `pytest` (dev).
- CLI entry point: `sentinel` -> `sentinel.cli:main`.
- Benchmark results go to `bench/results/` (gitignored); baselines to `bench/baselines/` (committed).
- Vault DB path: `SENTINEL_VAULT_DB` env var (default `:memory:`). Vault key: `SENTINEL_VAULT_KEY`
  (32-byte hex). Never commit key material or vault DBs.
- Judge model: local GGUF in `./models/` (gitignored), served via `docker compose up judge`.

## What is verified vs not (as of pilot draft)

- **Verified:** unit tests, offline benchmark suites, CLI demo with builtin scanner.
- **Not verified:** Betterleaks/OSV-Scanner CLI flags (adapters follow documented Gitleaks-compatible
  flags; check `--help`), llama.cpp `response_format`, CredData file layout in `creddata_eval.py`,
  OSV fixture CVE ids, and vendor-blog numbers in the research report.

## Before committing

1. `make test` passes.
2. `make bench` passes (offline suites + gates).
3. If you touched `bench/baselines/` or `bench/gates.yaml`: add `Baseline-Signed-By: <you>` trailer.
4. If you touched `docs/quality/ledger.yaml`: `python scripts/ledger_check.py` passes.
5. No raw secrets, keys, or vault DBs in the diff.
