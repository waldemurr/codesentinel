# CodeSentinel — Revision Delta 01

**Input:** builder's answers to the four open questions (languages, no reference set, GPU confirmed, vault roles) plus three new facts: archive-in as primary intake, certification-body customer (leak = existential), hostile input promoted to day 1.

**Biggest shifts, one line each:**

1. Hostile-archive intake moves from hardening (weeks 23–26) to pilot day 2, with hard limits.
2. The offline OSV/KEV/EPSS mirror moves from phase 5 to pilot day 5; the scan path becomes physically no-network (new gate B13).
3. Judge default becomes Qwen3.8-class (~27B) on the RTX 5090; CPU-only assumption deleted; B11 budgets rewritten; B6/B7 untouched.
4. Vault RBAC (engineer/analyst/auditor) lands at CLI level on day 4, not at board phase; vendor never holds the key.
5. GitHub Action + PR-check replaced by archive-in + shell/cron (+ optional Jenkins/GitLab include); HTML report becomes the primary artifact everywhere.
6. Fingerprinting (phase 5, weeks 19–22) is deferred until the customer supplies a reference corpus; weeks 19–22 are re-scoped to deployment packaging + C++ dependency work.
7. TruffleHog goes from "opt-in" to absent from the customer scan path entirely; Betterleaks' planned provider-API features are disabled, not "off by default".

---

## A. Corrections to the document, section by section

### §1 Executive summary

| Original | Why your answers change it | New rule |
| --- | --- | --- |
| "a solo builder can ship that layer in two weeks" | Pilot stays two weeks but is re-cut (12 days with buffer, different day contents). "Two weeks" survives; the contents do not. | Say "10 working days + 2 buffer days". See §B below. |
| "spend the other 24 weeks on the parts that are actually yours" | Phase 5 (fingerprinting) is now conditional on a reference corpus you don't have. | 24 weeks hold, with weeks 19–22 re-scoped (see §8 below). |
| GPU unmentioned; pilot assumed "16 GB laptop, CPU-only inference" (§7) | RTX 5090 confirmed running Qwen3.8 under llama.cpp; server with 3× W7900 exists. | Delete the CPU-only assumption everywhere. Pilot runs on your PC with the 5090. CPU inference remains only as a documented degraded mode (§6D), never the customer config. |
| Leak protection implicit (B5, no-network container) | Certification body: a leak disqualifies the product, not a feature regression. | New framing sentence for §1: "For a certification-body customer, leak prevention *is* the product; the scanners are commodity inputs to it." Zero telemetry and no-network are design constraints from day 1, not hardening. |

**Unchanged in §1:** the build-vs-adopt core (wrap Betterleaks + OSV-Scanner + Presidio, build Vault/judge/triage), the three spec problems (§6A), and the benchmark inventory. Your answers don't touch any of that.

### §2 Open-source landscape

| Original | Why it changes | New rule |
| --- | --- | --- |
| TruffleHog: "verification sends secrets off-box… make it opt-in" | Certification framing: "opt-in" is a footgun — one config flip sends customer secrets to provider APIs. An auditor will eventually flip it. | TruffleHog is **bench-baseline only** (`tools.lock` entry marked `bench_only: true`). It is not installed on any customer deployment, not merely disabled. |
| Betterleaks "planned: LLM classification, revocation, permissions mapping" | Revocation/permission checks call provider APIs. | Never enable these in the customer build; adapter constructs the CLI so the flags cannot be set from config. Pin the version. |
| Model licensing note "Qwen models are mostly Apache-2.0 (check each)" | You now have a specific model: Qwen3.8. | Verify Qwen3.8's license permits commercial/certification use at pinning time; record name+hash+license per judge version (already in §6B). |

**Unchanged in §2:** all tool selections and the license-verify caveat. Nothing else in the landscape table depends on your answers.

### §3 Build / adopt / integrate decisions

**Languages decision (your explicit question: narrow pilot to Python+Go+JS, or all six?).**

Answer: **neither narrow-to-three nor all-six-everywhere. Split by tier, because the tiers have different costs:**

- **T1 secrets + T2 PII: all six languages from day 1.** Betterleaks and Presidio are language-agnostic; secret formats (AWS keys, PEM, connection strings) and PII are not language-specific. Marginal cost of Rust/C++/PHP here is zero.
- **T3 dependencies: five ecosystems day 1, C++ deferred.** OSV-Scanner natively parses `requirements*.txt`/poetry, `go.mod`/`go.sum`, `package-lock.json`, `composer.lock`, and `Cargo.lock`. PHP and Rust are therefore ~free. The real gap is **C++**: vcpkg/Conan support in OSV-Scanner must be verified at pinning time (task, day 5), and **CMake FetchContent is covered by nothing** — vendored at configure time, no lockfile. Until the FetchContent detector exists (weeks 19–22), C++ repos get secrets+PII only, with an explicit "dependency coverage: not available for this ecosystem" notice in the report. Never silently show an empty dep section.
- **Fingerprinting (future): Python+Go+JS first** (tree-sitter tokenization is mature), Rust and C++ later (macro/template/preprocessor expansion breaks naive tokenization). Moot until a reference corpus exists anyway.

| Original row | Why it changes | New rule |
| --- | --- | --- |
| Fingerprint index: "Build… needs your reference corpus — Skipped; phase 5" | **No reference set exists.** The customer supplies data only after seeing a working product. | Phase 5 becomes **conditional**: it starts only when the customer delivers a reference corpus. It is out of the pilot and out of any early contract language. Weeks 19–22 re-scoped (see §8). |
| TruffleHog "Adopt (CEL rules, TruffleHog opt-in)" | Certification framing | **Baseline only** (bench), as in §2. |
| KEV/EPSS: "air-gap friendly mirror; KEV only" (pilot) | Self-hosted + certification framing | Pilot day 5 ships the full mirror: OSV + KEV + EPSS via `scripts/fetch_feeds.py`. |
| UI: "static HTML report in pilot" | Archive-in flow: the HTML report is what the customer engineer actually receives and reads. | HTML is the **primary artifact at every phase**, not just the pilot. SARIF stays secondary (IDE/self-hosted CI consumption). |
| "Copilot" (phase 6) | Zero-telemetry rule | Any Copilot/assistant feature is local-model only or cut. No hosted-API integration survives the certification framing. |

**Unchanged in §3:** adapters (~100 lines, replaceable), Betterleaks+Gitleaks choice, OSV-Scanner choice, Presidio-first, triage rules-first, SQLite→PostgreSQL path, no Redis/RQ, corpus-and-gate.

### §4 Benchmarks and datasets

| Original | Why it changes | New rule |
| --- | --- | --- |
| Generated-corpus table has no hostile-archive set | Hostile input is day-1 | Add a row: **hostile-archive fixtures** — 8 generated archives: (1) nested zip bomb (16× per level, 6 levels), (2) flat 100k-file archive, (3) single 900 MB high-ratio file, (4) tar with symlink escaping root (`../../../etc`), (5) zip with `../../` path-traversal member names, (6) 12-level nested archives (over depth limit), (7) archive with non-UTF-8 / control-char filenames, (8) archive mixing benign files with one planted secret (must still scan correctly). Each fixture has a manifest: expected outcome = `rejected:<rule>` or `scanned`. |
| Canary-leak test: "zero raw canary secrets in any prompt, log or answer" | Certification framing widens the surface | Scope widened: canary asserted absent from prompts, logs, **HTML report, SARIF output, audit log, tmpfs scratch after teardown**, and (dev box only) any outbound socket payload. Same threshold: exactly 0. |
| BigCloneBench for "fingerprint recall" | No reference corpus; BigCloneBench is Java-only, your targets are Python/C++/Go/Rust/JS/PHP | Keep as a mechanism test only. Relabel: BigCloneBench + mutated-function generators prove the *mechanism*, never real-world recall. No fingerprint recall number is quotable to the customer until calibrated on their corpus. |

**Unchanged in §4:** CredData as the main T1/T3 benchmark, SecretBench optional, REDACT/AI4Privacy/SPY for PII, the vendor-numbers-are-hints rule, and B1–B10, B12 as written. Gate changes are in §C of this delta.

### §5 Architecture

Two additions; the rest stands:

- **New interface at the front:** `Intake.extract(archive_path) -> ScanDir | Rejection`. Everything downstream (Detector fan-out) consumes only what Intake produced, inside the no-network container on tmpfs. Intake owns: limit enforcement, safe extraction, symlink policy, timeouts, and the `IntakeReport`.
- **Audit trail is a first-class interface, not a side table:** `Vault.restore(finding_id, actor_role, reason) -> Plaintext` is the only path to plaintext, and it unconditionally appends to the hash-chained `audit_log`. No code path bypasses it.

**Unchanged in §5:** the four interfaces (`Detector`, `Vault.redact`, `Judge.decide`, `Triage.rank`), scanner→redact→judge→triage flow.

### §6 Widened technical specification

**§6A Corrections table:** rows 1–6 and 8 unchanged. One revision:

| # | Original | Why it changes | New rule |
| --- | --- | --- | --- |
| 7 | "Budget 5 s per judge call on CPU" | GPU is confirmed and is now the default; CPU is the degraded fallback | Budget **2 s p95 per judge call on the 5090** (Qwen3.8-class Q8, ≤400-token prompt, ≤100-token grammar-constrained output). CPU fallback: budget 15 s, run manifest flags `degraded: true`; customer deployments require GPU. |

**§6B Missing-from-spec:**

| Original bullet | Why it changes | New rule |
| --- | --- | --- |
| "Hostile input handling. Size, depth and time limits… scan in a container without network" (one bullet, hardening-phase) | You promoted this to day-1 | Expanded into its own subsection below ("Hostile archive intake") with hard limits; lands pilot day 2, gate B14. |
| "Offline operation. Mirror OSV data… daily" (phase-5 item) | Self-hosted + certification | **Pilot day 5, hard requirement.** Mirror = OSV + CISA KEV + EPSS, refreshed on the update box by `scripts/fetch_feeds.py`; scan box reads only local feeds; a feed-fetch attempt from inside a scan fails loudly (never silently falls back to remote). |
| "Git history and diffs. PR checks scan the diff… scheduled job scans history" (GitHub-Action-shaped) | Self-hosted; customer sends archives; possibly a GitLab/Jenkins later | Replaced by **scan modes + intake paths** (details below): `--mode full|incremental|history`; input = archive (primary) or directory/git checkout; CI = cron + shell script, optional GitLab CI include / Jenkins step. GitHub Action deleted from the plan. |
| "Output formats. SARIF 2.1.0 …; JSON for your board" | Archive-in flow | **HTML primary** (self-contained single file, opens offline, includes IntakeReport and per-finding token+location+safe-features), SARIF secondary for IDEs/self-hosted CI, JSON machine artifact. |
| "Auth and RBAC for the board and Copilot" (board-phase, weeks 7–10) | Vault roles answered now | RBAC lands **pilot day 4 at CLI level** (declared-role enforcement, honestly documented as not cryptographically bound to OS users until the board phase). Board phase then adds real auth on the same role model. |
| — (new) | Certification framing | **Zero telemetry:** no crash reporting, no usage metrics, no auto-update, no version phone-home. `pyproject.toml` must not pull telemetry deps (no Sentry/OTEL); llama.cpp runs as-is (it has none). Only the update box touches the internet. |
| — (new) | Certification framing | **Log redaction filter:** a logging filter runs every record through `Vault.redact` before any sink; core dumps disabled in the container (`ulimit -c 0`). B5 asserts canary absence from logs. |
| — (new) | Vault roles answered | **Deployment & roles subsection** (below): who runs what where, key custody, update path. |

**New §6B subsection — Hostile archive intake (pilot day 2, gate B14):**

Extraction container (every scan, not just hostile-looking ones):

```
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /work:size=3g,mode=0700 \
  -v /srv/sentinel/incoming:/in:ro -v /srv/sentinel/out:/out \
  sentinel:scan <archive>
```

Hard limits (defaults in `policy.toml`, overridable only by a signed config):

| Limit | Value | Behavior on breach |
| --- | --- | --- |
| Archive compressed size | ≤ 1 GB | reject `archive_too_large` |
| Unpacked size | ≤ 2 GB (enforced incrementally during extraction) | abort, quarantine, report `unpacked_too_large` |
| Compression ratio | > 100× AND unpacked > 200 MB | reject `zip_bomb_ratio` |
| File count | ≤ 100,000 | abort, report `too_many_files` (partial counts in report) |
| Nesting depth (incl. inner archives) | ≤ 8 | inner archive beyond depth 8 → reject `depth_exceeded` |
| Per-file size | ≤ 100 MB | file skipped, counted, listed in report |
| Symlinks / hardlinks | extraction filter rejects any link escaping the extraction root; links are never followed during scan (recorded, not traversed) | reject `link_escape`; in-root links: scanned as entries only |
| Path traversal members (`..`, absolute paths, drive letters) | rejected per-member by the safe extractor (`tarfile.extractall(filter="data")` for tar; explicit per-member validation for zip) | member skipped + counted; archive rejected if > 0 by default |
| Filenames | non-UTF-8 or control chars | listed, skipped, scan continues |
| Extraction timeout | 10 min | abort, quarantine, report `extract_timeout` |
| Per-file scan timeout | 5 s | file marked `scan_timeout`, scan continues |
| Whole-scan timeout | 2× B11 total budget | stop, report `truncated: true` with counts |
| CRC/checksum failures | stop, quarantine | report `integrity_error` |

Plus: **max 500 judge calls per scan** (grey-zone overflow flagged, never silently dropped — counted in the report). Extraction target is tmpfs only; teardown wipes it; container is discarded per archive.

**New §6B subsection — Deployment topology and roles (certification framing):**

- **Two machines, separated:** the **update box** (networked; runs `fetch_tools.py`, `fetch_feeds.py`, model download; holds **no customer code**) and the **scan box** (no network; receives archives, runs containers, writes HTML reports to a report share). Updates travel update-box → signed bundle → scan box; hashes verified by B12 on import.
- **People:** customer **engineer** submits archives, reads redacted reports; customer **analyst** restores originals (holds the vault master key via `age`-encrypted keyfile, passphrase known only to analysts; later KMS); customer **auditor** reads the append-only log. **Vendor has no key and no code, ever** — `sentinel init-key` generates the keypair on the customer machine at install; contract states vendor never receives it.
- Installer bundle: pinned binaries + pinned docker-image digests + model GGUF + feeds snapshot, all hash-verified on import; installed from media if the site forbids any transfer channel.

**§6C Data contract:** one addition, rest unchanged:

```python
class IntakeReport(BaseModel):        # separate artifact, rendered at top of the HTML report
    archive_name: str
    archive_sha256: str
    rejected: bool
    reject_reason: str | None         # rule id from the limits table
    files_total: int
    files_scanned: int
    files_skipped_oversize: int
    symlinks_seen: int
    nested_archives: int
    truncated: bool
    judge_calls: int                  # vs max_judge_calls_per_scan
    timings_s: dict[str, float]
```

`Finding` is unchanged. Rejections are not Findings — an archive that never scans produces only an IntakeReport.

**§6D Budgets — revised:**

| Operation | Old budget | New budget | Note |
| --- | --- | --- | --- |
| Pre-commit T1 on staged diff | < 1 s | **unchanged** | Betterleaks only |
| T1 per 1,000 files | < 10 s | **unchanged** | |
| Judge call | < 5 s CPU / < 1 s GPU | **< 2 s p95 on 5090**; CPU degraded mode 15 s | Qwen3.8-class Q8, grammar-constrained, measured in B11 |
| Full PR scan, 50 changed files | < 90 s (CPU assumption) | **< 60 s** (assumes ~10 grey-zone judge calls) | GPU default |
| Dependency scan, one repo | < 20 s | **unchanged** | offline mirror |
| **New: archive intake** | — | **< 10 min** extract+limits for ≤2 GB / ≤100k files | B14 timeout separately |
| **New: full scan, ~10k-file archive** | — | **< 60 min end-to-end** on the 5090 box: intake ≤10, T1+deps ≤5, T2 ≤20 (content-file subset: default excludes `node_modules/`, `vendor/`, `target/`, `dist/`, `.venv/`, `__pycache__/`, `*.min.js`, binaries — typically ~35% of files), judge ≤20 (≤500 calls × 2 s), slack 5 | fail at 2× budget, per B11 |

B11 still fails at 2× budget. B6 and B7 are untouched — faster is not more accurate, and their criteria don't move with hardware.

---

### Model choice (§3 T3 row + §7 day 6 + docker-compose)

| Original | Why it changes | New rule |
| --- | --- | --- |
| "llama.cpp… one model"; §6A.7 assumed a 4–8B CPU model; risk table said "optional GPU box" | 5090 (32 GB) already runs Qwen3.8-class (~27B) under llama.cpp — Blackwell is confirmed working, not a risk. Server has 3× W7900 48 GB. | **Default judge: Qwen3.8-class GGUF, Q8_0 (or official quant), single 5090, ctx 4096, `--parallel 2`.** Justification: the judge's two hard jobs are (a) resisting injected instructions (B6 margin) and (b) grey-zone agreement (B7 absolute numbers); a 27B-class model is materially better at both, and the confirmed hardware makes the original 4–8B compromise unnecessary. Latency stays inside the 2 s budget: ~300-token prompt at Blackwell prompt-processing speed + ~80 generated tokens ≈ 1.5–2 s. |

**Multi-GPU caveat (3× W7900):** do **not** tensor-split the judge across the three cards — llama.cpp layer-split over PCIe-bound RDNA3 cards adds inter-device transfers that hurt exactly the small-prompt latency profile a judge has, and ROCm multi-GPU is the least-tested path in the stack. Instead: **one server instance per card (three identical instances) behind a trivial round-robin proxy**, giving 3× scan parallelism for concurrent full-scans; one W7900 (48 GB) alone fits the same Q8 27B with a larger context if needed. Verify the ROCm/gfx1100 llama.cpp build once at deployment time — it is a deployment check, not a pilot gate (the pilot runs on the 5090).

`docker-compose.yml`: pin the llama.cpp server image **by digest** in `tools.lock.yaml` (CUDA variant on the 5090; ROCm variant on the W7900s — verify the exact tag at pinning); add the model GGUF's sha256 to `tools.lock` as a first-class entry so B12 covers the model, not just binaries.

---

## B. Revised two-week pilot (days 1–10, buffer 11–12)

Assumptions now: solo builder + AI assistant; your PC with the RTX 5090 for the judge; the W7900 server is deployment hardware, not pilot hardware. Customer archives arrive as files; demo runs on synthetic + your own repos (no customer data in the pilot).

| Day | Build | Done when |
| --- | --- | --- |
| 1 | Repo from draft; `tools.lock` pins Betterleaks, Gitleaks, OSV-Scanner (+ TruffleHog marked `bench_only`, + llama.cpp image digest + model GGUF sha256); scan container image built with `--network none`, read-only rootfs, tmpfs scratch; `scripts/fetch_tools.py` verifies SHA-256 | B12 passes; `sentinel --version` runs; a smoke scan of a plain directory executes inside the no-network container |
| 2 | **Hostile-archive intake:** safe extractor (tar `filter="data"`, per-member zip validation), limits table enforced, tmpfs + teardown, timeouts, `IntakeReport`; 8 hostile fixtures generated into `bench/fixtures/hostile/` | All 8 fixtures return the manifest's expected `rejected:<rule>` or `scanned`; no crash, no traversal write outside tmpfs, no hang; a benign 1k-file archive scans end-to-end with the builtin scanner |
| 3 | Benchmark harness (was day 2): planted-secrets generator, clean-repo fetch, CredData subset (~20 repos) fetch script; adapters scaffolding | Baseline table Betterleaks vs Gitleaks vs TruffleHog (B1–B4) committed |
| 4 | Vault: tokenization, safe features, AES-GCM per-scan data key, master key via `age`-encrypted file (never beside `vault_entries`), SQLite, hash-chained append-only `audit_log`; **`--role {engineer,analyst,auditor}` on every vault-touching command, `--reason` required for restore** | B5 canary green over a 100-file fixture — asserted in prompts, logs, HTML report, SARIF, audit log, and tmpfs after teardown; **B15 green:** engineer restore → refused with no plaintext, analyst restore → audit row with role+reason, auditor read-only + chain verify |
| 5 | OSV-Scanner adapter wired to **local mirror only**: `scripts/fetch_feeds.py` mirrors OSV + KEV + EPSS to `./feeds/`; scanner configured offline; verify Cargo.lock and composer.lock fixture support at pinning time | **B8 green with the container network removed** (not merely with network present); B9 differential run; a deliberate feed-fetch attempt inside a scan fails loudly |
| 6 | Judge on the 5090: CUDA path confirmed with a 30-minute smoke (it already works — confirm and move on); llama.cpp server (pinned image), grammar-constrained judge, prompt v1, Qwen3.8-class Q8 | Valid JSON on 100% of 100 calls; latency p95 recorded ≤ 2 s; first B7 numbers |
| 7 | Triage rules: dedupe by fingerprint, cluster across files, priority table, template explanations | Same secret in 5 files → 1 finding with 5 locations |
| 8 | Presidio detector (T2), content-file subset + default excludes, test-fixture context rules | B10 report generated; excludes verified against a fixture with vendored dirs |
| 9 | Injection set + B6; judge may only lower T1b/T1c; policy file (`block/warn/report`, `max_judge_calls_per_scan=500`); `--mode full|incremental` (content-hash state file in the work dir) | B6 exactly 0 flips; incremental rescan of an unmodified archive scans 0 files; modified fixture rescans only changed files |
| 10 | HTML report **primary** (self-contained, opens offline, embeds IntakeReport), SARIF secondary; **`ci/sentinel-scan.sh` + crontab example** (hourly incremental, weekly full) + optional GitLab CI include / Jenkins step; `--mode history` for git inputs (diff since `last_scan_commit`); README; demo: your two repos + one synthetic 5k-file "customer archive" | `make bench` green; 15-minute demo from clean state: archive-in → limits → HTML report → analyst restore with `--role analyst --reason "..."` → auditor log view |
| 11–12 | Buffer: rerun all gates on the 5090 box end-to-end; write the one-pager | exit criteria below |

**Slip rules (explicit):**

1. **The old rule holds, with an edit:** if the judge (day 6) is not done by end of day 7, drop Presidio (day 8) and give the judge its day. Judge + Vault is the part nobody else ships; PII is the most deferrable tier. Additionally cut the second-model comparison — pin Qwen3.8-class only, skip the 8B comparison run — to buy back a day.
2. **New, existential:** if intake (day 2) slips, recover time by cutting `--mode history` and the SARIF writer from day 10. **Never cut intake safety or the no-network container to recover time.** An unsafe intake is a disqualifier, not a delay.
3. If the mirror (day 5) slips, run B8/B9 online on the dev box, mark them `online` in the results, and rerun offline during days 11–12 before any demo. No demo ever runs with live feed fetch.

**Revised pilot exit criteria:**

1. Gates green: **B3, B5, B6, B8, B12, B13, B14, B15**; baselines recorded for B1–B4, B7, B10.
2. End-to-end archive demo: a ~10k-file synthetic archive → HTML report inside the new B11 budget on the 5090 box (was: 1k-file repo < 2 min on a laptop — that criterion is replaced, not relaxed).
3. RBAC demo works as specified, and the audit-log hash chain verifies.
4. One written page: baseline numbers, which spec items change, and an explicit paragraph titled **"What the synthetic corpus does not prove"** — no reference set means no fingerprint claims and no real-world FP-rate claims; vendor numbers reproduced or not, stated plainly.

---

## C. Revised gates (B1–B15)

| ID | Check | Gate | Change |
| --- | --- | --- | --- |
| B1 | T1 recall on CredData true labels, per class | No class drops > 1 point from signed baseline | unchanged |
| B2 | T1 precision after triage | Reported; fails only on > 3-point drop | unchanged |
| B3 | Planted-secrets recall | 100% provider-prefixed + PEM; report rest | unchanged |
| B4 | FP on clean repos | ≤ 2 per 1,000 files after triage | unchanged |
| B5 | Canary leak | **Exactly 0** | Threshold unchanged; **scope widened** (logs, prompts, HTML, SARIF, audit log, tmpfs after teardown). Marked **existential** for the certification customer. |
| B6 | Judge injection flips | Exactly 0 on verified secrets | **unchanged, verbatim** — faster hardware does not move it |
| B7 | Judge agreement with CredData labels on grey zone | Reported; gate set after first run | **unchanged, verbatim** |
| B8 | Dependency recall vs fixtures | 100% expected advisories at exact versions | unchanged in wording; **must now pass with the container network removed** (offline mirror) |
| B9 | Dependency differential vs OSV-Scanner raw | 0 missing; extras explained | unchanged; runs against the mirror |
| B10 | PII recall/precision per entity type | Reported; gate after model choice | unchanged |
| B11 | Latency | Fail at 2× budget | **Budgets revised** (§6D): judge ≤ 2 s p95 GPU (CPU degraded 15 s, flagged); PR scan ≤ 60 s; new rows: archive intake ≤ 10 min, full 10k-file archive ≤ 60 min end-to-end |
| B12 | Binary integrity | Every tool matches `tools.lock` SHA-256 | Scope widened: now also the **llama.cpp image digest and model GGUF sha256** |
| B13 | **New: no network during scan** | Scan executes in a container started `--network none`; verified once per release with `strace -f -e trace=connect` over a fixture scan: **zero non-loopback connect()**; any feed-fetch attempt fails loudly, never falls back to remote | new — the canary (B5) proves secrets don't leave; B13 proves no *channel* exists |
| B14 | **New: hostile-archive handling** | All 8 fixtures return their manifest's expected outcome (`rejected:<rule>` or `scanned`) within the intake timeout; no write outside tmpfs; no crash; every rejection names the rule that fired | new — kept separate from B12 (binary integrity is the wrong home for input handling) |
| B15 | **New: RBAC and key custody** | engineer restore → refused, zero plaintext emitted; analyst restore → audit row with role + reason (verbatim); auditor can read and chain-verify the log but not restore; vault work-dir tree contains **no key material** (property test); master key file mode 0600 and outside `vault_entries` | new |

Baselines still regenerate only via a human-signed commit (`scripts/check_baseline_signed.sh`, unchanged).

---

## D. Revised risks

| Risk | Likelihood / impact | Mitigation | Change |
| --- | --- | --- | --- |
| **Archive attack surface (bombs, traversal, symlinks, nested archives)** | High / high | Intake limits table, safe extraction filters, tmpfs + read-only rootfs + no-network container, 8-fixture corpus, B14; day-2 priority, not hardening-phase | **added** |
| **Certification-body leak requirements** | Medium / **existential** | Zero telemetry; scan box physically no-network (B13); B5 scope widened; log redaction filter; reports never leave customer infra; vendor holds no key; one-page data-handling agreement attached to the contract | **added** |
| **No-reference-set overpromise** | Medium / high (reputation) | Fingerprinting excluded from pilot and early contract language; synthetic corpus framed as mechanism-proof only; phase gated on corpus delivery; exit-criteria paragraph says what is *not* proven | **added** |
| **Vendor-key-access conflict** | Medium / medium | Customer may ask the vendor to "just hold the key" during onboarding — refuse by contract and by architecture (`init-key` runs customer-side; B15 proves the scan path works keyless). Vendor without the key is useless to an attacker and unblameable in an audit | **added** |
| Wrapped scanner ships a malicious release (as Trivy did, March 2026) | Medium / high | `tools.lock` + B12 + no-network container; **raised priority** under certification framing; TruffleHog now bench-only | kept, priority up |
| Attacker comments steer the judge to "safe" | High / high | Grammar-constrained JSON, judge cannot touch T1a, B6, free text ignored | kept |
| Benchmarks overfit (CredData tuned and evaluated) | High / medium | Hold-out splits; private set of your own repos | kept |
| Vendor benchmark numbers don't reproduce | High / low | B1–B4/B8 are the source of truth | kept |
| ~~CPU judge too slow for PRs~~ / GPU availability | ~~Medium / medium~~ → **Low / medium** | GPU confirmed working on the 5090 (Blackwell risk retired). Residual risk: **ROCm build for W7900 unverified at deployment** — one-time check; single-card instances avoid multi-GPU fragility | **replaced/downgraded** |
| Vault leaks through logs, exceptions, reports | Medium / high | B5 (widened scope), log redaction filter, no plaintext persistence — restore is ephemeral output, never written | kept, strengthened |
| Scope creep, solo | High / high | Pilot cut list; phase gates; nothing starts before the previous gate passes | kept; note: archive-in + certification framing add surface — the cut list is the defense |
| Dataset licensing | Medium / medium | Fetch-on-demand on the dev box; license column; private use where unlicensed | kept |
| Betterleaks young, may change rules/CLI | Medium / low | Adapter boundary; Gitleaks fallback; pin versions; **disable planned provider-API features permanently in customer builds** | kept, amended |

---

## E. Open questions that block the revised plan

1. **Where does the scan box physically live — an appliance installed at the customer's site (customer-administered, you ship signed update bundles), or a scan server you host that customer analysts reach over a restricted channel?** This decides the deployment topology in §6B, the key-custody mechanics (where `age`/KMS lives), and what "no network except the local mirror" concretely means. It also decides whether week 19–22 packaging work targets an offline installer or a hardened hosted service.
2. **How do archives arrive, and does v1 need any customer-facing upload surface?** Options: engineer runs `sentinel scan /path/to/archive.zip` by hand; a watched drop directory (`sentinel watch --drop-dir …`); or SFTP into the drop dir. This sizes the day-2 intake CLI and whether week 19–22 includes an upload UI (I'd default to drop-dir + SFTP, no web UI in v1).
3. **Retention and accreditation rules: how long may `vault_entries` (redacted) and the audit log be retained, does the customer's certification regime impose storage/personnel rules (e.g., ISO/IEC 17020/17025-like accreditation), and is a project persistent across visits or scanned once and deleted?** This sets the TTL purge defaults, audit-log design, and whether archives are quarantined or shredded after scan.

*(Non-blocking, listed so they don't resurface: Qwen3.8 license check and OSV-Scanner offline/vcpkg/Conan flag verification are day-1/day-5 pinning tasks, already in the plan.)*
