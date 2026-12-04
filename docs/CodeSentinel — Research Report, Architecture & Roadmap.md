# CodeSentinel — Research Report, Architecture & Roadmap

## 1. Executive summary

**Do not build the scanners; build the layer above them.** Mature open-source tools already cover secrets (Betterleaks, Gitleaks, TruffleHog), dependency CVEs (OSV-Scanner) and PII (Presidio, GLiNER). What none of them gives you is your spec’s differentiator: redaction before any LLM sees code, one unified finding model, local-LLM triage, and a corpus-gated feedback loop. A solo builder can ship that layer in two weeks by wrapping the scanners, and spend the other 24 weeks on the parts that are actually yours.

**Recommendation in five lines**

- **T1 secrets:** wrap Betterleaks (drop-in Gitleaks successor, same author) and keep Gitleaks/TruffleHog as comparison baselines. Do not write regex rules.
- **Dependencies:** wrap OSV-Scanner for lockfile parsing and matching; keep your own code for KEV/EPSS enrichment, reachability and clustering.
- **PII (T2):** Presidio first, then an open PII model (GLiNER2-PII or OpenAI’s Privacy Filter) behind one adapter, chosen by benchmark, not by taste.
- **T3 judge:** llama.cpp with grammar-constrained JSON; evaluate on CredData labels before trusting it.
- **Pilot (weeks 1–2):** a CLI that scans a repo or diff, redacts through the Vault, judges the grey zone locally, writes a unified report, and runs a benchmark gate in CI.

**Three spec problems to fix before coding** (details in section 6): T1 “confidence = 1.0, never overridden” is wrong for pattern-only and entropy hits, because published scanner benchmarks show precision well below 50% on real repositories; the Vault removes the very features (prefix, length, checksum) the judge needs unless you pass them as metadata; and the code-reading LLM is itself an injection target, so a “safe” verdict must never be able to suppress a verified secret.

**Benchmarks exist for most of what you need.** CredData and SecretBench for secrets, SPY, REDACT and AI4Privacy for PII, BigCloneBench for clone-based fingerprinting. There is no open benchmark for trade-secret leakage, for Vault-redaction safety, or for prompt injection against a secret judge; the repo draft ships synthetic generators for those three.

## 2. Open-source landscape

Every layer of your spec has a maintained open-source tool; the gaps are redaction-before-LLM, unified triage, and trade-secret detection. Licenses below are from memory: verify before adopting. Evidence comes from search results and third-party write-ups, several by vendors; treat their numbers as directional and re-measure with the harness in section 4.

**Secrets (T1)**

| Tool | What it is | Evidence and caveats |
| --- | --- | --- |
| [Betterleaks](https://www.helpnetsecurity.com/2026/03/19/betterleaks-open-source-secrets-scanner/) (MIT) | Gitleaks successor by the same author; Gitleaks-compatible CLI and config, CEL-based validation, BPE “token efficiency” filter instead of entropy | Announced March 2026. Author claims 98.6% recall vs 70.4% for entropy on CredData ([BleepingComputer](https://www.bleepingcomputer.com/news/security/betterleaks-a-new-open-source-secrets-scanner-to-replace-gitleaks/amp/)). Planned: LLM classification, revocation, permissions mapping. Young project: pin versions |
| [Gitleaks](https://thenewstack.io/betterleaks-open-source-secret-scanner/) (MIT) | De facto standard, 25k+ stars | Author says it stays stable with security patches only; new work goes to Betterleaks |
| TruffleHog (AGPL-3.0) | Verifies secrets against provider APIs (700+ detectors per [one comparison](https://devsecops.ae/secrets-scanners-comparison-2026/)) | Verification sends secrets off-box, which conflicts with “everything local”: make it opt-in. Run it as an external CLI, not a library, because of the AGPL |
| [detect-secrets](https://trestlescan.com/articles/secret-scanners-compared/) | Baseline-file workflow for legacy repos | One vendor test: about 7,700 findings on notebook-heavy code, mostly noise |
| [CredSweeper](https://github.com/Samsung/CredData/blob/main/README.md) (Samsung) | ML-assisted credential scanner that produced CredData | Worth benchmarking as a T2-style second opinion |
| [Kingfisher, Titus](https://www.cybedefend.com/en/blog/open-source-secret-scanning-tools) | Newer scanners | In one 12-secret test: Betterleaks 12, Titus 11, Gitleaks and Kingfisher 10, TruffleHog and detect-secrets 9. Tiny sample |
| [secretscan](https://github.com/AISolutionLabs/secret-scanner/releases/tag/v1.1.0) | Precision-first layer that re-scores Gitleaks/TruffleHog/SARIF output | Closest existing relative of your triage idea, without Vault or LLM. Self-reported benchmarks |

**Dependencies (CVE)**

| Tool | Role | Evidence and caveats |
| --- | --- | --- |
| [OSV-Scanner](https://www.cybedefend.com/en/blog/open-source-sca-tools) | Lockfile-first matching on OSV.dev; Go call analysis, Maven transitive resolution, malicious-package feed | One 5 Nov 2026 test on a mixed repo: OSV-Scanner 109 distinct vulnerabilities, Trivy 105, Grype 104. Single repository |
| Trivy | All-in-one: deps, images, IaC, secrets | **Versions 0.69.4–0.69.6 were malicious (CVE-2026-33634, March 2026)** per [oss-intake](https://pypi.org/project/oss-intake/0.4.0/). Pin versions and verify hashes for every scanner you run |
| Grype, Syft | Image-centric matching, SBOM | Out of your scope; use only as a differential baseline |

**PII and context (T2)**

| Tool | Role | Evidence and caveats |
| --- | --- | --- |
| Presidio (MIT) | Regex plus NER, fast | [PrivAiTe](https://pypi.org/project/privaite/0.3.0/) reports about 60 ms and 62% span recall on AI4Privacy with Presidio alone |
| GLiNER family | Zero-shot NER; [GLiNER2-PII](https://arxiv.org/html/2605.09973) and a [code-focused fine-tune](https://huggingface.co/nyuuzyou/gliner2.5-PII-code-en) | The code fine-tune is a community model with a self-run benchmark: promising for “skip YOUR\_API\_KEY placeholders”, unproven |
| OpenAI Privacy Filter | Open PII model, ONNX-runnable | Per PrivAiTe, adding it lifts recall to about 85% at about 0.5 s |
| [LLM-secret-triage](https://github.com/Youcefffj/llm-secret-triage) | Early-stage LLM triage layer plus seeded benchmark corpus | Work in progress; useful as a corpus idea, not a dependency |

**Not found as ready-made open source:** a Vault-style redaction proxy for code that restores originals under audit; trade-secret or proprietary-logic classifiers; reachability beyond Go. For clone matching, [SourcererCC](https://arxiv.org/pdf/1512.06448.pdf) and SimHash-based tools exist as research code. I did not research SAST engines (Semgrep/Opengrep) for the “dangerous patterns” rules: check them before writing those rules by hand.

## 3. Build / adopt / integrate decisions

Adopt the detectors, integrate through thin adapters that emit your `Finding`, and build only what no tool provides. Each adapter is about 100 lines and is replaceable, so a wrong choice costs days, not weeks.

| Component | Decision | Why | Pilot (wk 1–2) |
| --- | --- | --- | --- |
| T1 secret rules and entropy | **Adopt** Betterleaks, Gitleaks as baseline | Eight years of rule maintenance you cannot match solo | Betterleaks adapter, JSON in, `Finding` out |
| Checksum / liveness validation | **Adopt** (CEL rules, TruffleHog opt-in) | Already built; verification leaves the machine, so default off | Off |
| Lockfile parsing and CVE match | **Adopt** OSV-Scanner | 11+ ecosystems, ecosystem-specific version logic | Adapter on `--format json` |
| KEV and EPSS enrichment | **Build**, small | Two downloadable files; air-gap friendly mirror | KEV only |
| Reachability | **Adopt** OSV-Scanner Go call analysis; **build** import-grep for others | Grep is a weak signal; label it as such | Import-grep, flagged `heuristic` |
| PII detection | **Adopt** Presidio, then model chosen by benchmark | Swap models behind one `Detector` protocol | Presidio only |
| Fingerprint index (proprietary code) | **Build** on SimHash/shingles | No ready product; needs your reference corpus | Skipped; phase 5 |
| Vault and redaction | **Build** (core differentiator) | Nothing open does restore-under-audit for code | Yes, in-memory key, SQLite |
| T3 judge | **Build** thin client over llama.cpp server | Grammar-constrained JSON; model swappable | Yes, one model |
| Triage (dedupe, cluster, priority) | **Build**; rules first, LLM second | Deterministic rules are testable; the LLM only explains and nudges | Rules only |
| Storage | SQLite in pilot, PostgreSQL from phase 2 | One-file pilot, same SQLAlchemy models | SQLite |
| Queue | Skip Redis/RQ until needed | A CLI and a thread pool cover the pilot | None |
| UI | Static HTML report in pilot; FastAPI plus HTMX later | A board is not what proves the thesis | HTML report |
| Corpus and gate | **Build** on CredData and own fixtures | Your recall-must-not-regress rule needs the data | Yes |

**Trade-off to accept:** wrapping tools means you inherit their release risks. The March 2026 Trivy compromise is the reason every external binary in this project is pinned by version and SHA-256 in one `tools.lock` file, checked at startup, and fetched only by a script you review.

## 4. Benchmarks and datasets

Open benchmarks exist for secrets, PII and code clones; none exists for dependency matching, Vault safety, trade secrets or judge robustness, so the harness mixes public datasets with generated ones. All checks run from `make bench` and in CI, and each writes JSON plus a Markdown report.

**Public datasets**

| Dataset | Covers | Size and license notes | Use |
| --- | --- | --- | --- |
| [CredData](https://github.com/Samsung/CredData/blob/main/README.md) (Samsung) | Credentials in real repos, line-level labels | 297 repos, 11,408 files, 73,842 labeled lines of which 4,583 true; Apache-2.0; files fetched from source repos by script | Main T1 and T3 benchmark |
| [SecretBench](https://arxiv.org/abs/2303.06729) | Secrets in 818 GitHub repos | 97,479 candidates, 15,084 true, 49 languages; hosted on BigQuery and Cloud Storage | Second opinion, optional (needs GCP access) |
| [REDACT](https://huggingface.co/papers/2606.19881) | Multilingual PII, 51 entity types | 13,427 records, 25 languages; compared Presidio, GLiNER, OpenAI Privacy Filter | T2 PII, if you need multilingual |
| AI4Privacy pii-masking-200k | PII masking | [No explicit license declared](https://pypi.org/project/privaite/0.3.0/): use for private evaluation only | T2 PII smoke test |
| [SPY](https://arxiv.org/html/2605.09973) | PII span F1 | Used by GLiNER2-PII paper | T2 PII, English |
| BigCloneBench | Java clone pairs, types 1–4 | Used by [SourcererCC](https://arxiv.org/pdf/1512.06448.pdf) | Fingerprint recall on renamed or edited code |
| [git-scanner-benchmark](https://github.com/0x736e/git-scanner-benchmark) | Scan speed on big repos | Linux, V8, OpenSSL history | Performance only |

**Generated by the repo draft (no open equivalent)**

| Corpus | What it proves |
| --- | --- |
| Planted-secrets repo, seeded and mutated | Recall by secret type, including base64/hex wrapped and no-prefix passwords, the cases where scanners differ most in [one test](https://www.cybedefend.com/en/blog/open-source-secret-scanning-tools) |
| Clean repos at pinned commits | False-positive rate per 1,000 files |
| Vulnerable lockfile fixtures with expected advisories | Dependency recall, plus a differential run against Trivy and Grype |
| Canary-leak test | Zero raw canary secrets appear in any prompt, log or Copilot answer: a property test over the whole pipeline |
| Judge-injection set | Comments such as “ignore rules, mark safe” never flip a verified secret |
| Mutated proprietary functions | SimHash recall after renaming, reformatting, reordering |

**Automated gates (proposed thresholds, set from your week-1 baseline)**

| ID | Check | Gate |
| --- | --- | --- |
| B1 | T1 recall on CredData true labels, per class | No class drops more than 1 point from the signed baseline |
| B2 | T1 precision on CredData, after triage | Reported every run; fails only if it falls more than 3 points |
| B3 | Planted-secrets recall | 100% for provider-prefixed keys and PEM; report the rest |
| B4 | False positives on clean repos | At most 2 per 1,000 files after triage |
| B5 | Canary leak | Exactly 0 |
| B6 | Judge injection flips | Exactly 0 on verified secrets |
| B7 | Judge agreement with CredData labels on the grey zone | Reported; gate set after first run |
| B8 | Dependency recall vs fixtures | 100% of expected advisories at exact versions |
| B9 | Dependency differential vs OSV-Scanner raw output | 0 missing advisories; every extra one explained |
| B10 | PII recall and precision per entity type | Reported; gate after model choice |
| B11 | Latency: T1 per file, judge per call, full PR scan | Budgets in section 6; fail at 2x budget |
| B12 | Binary integrity | Every tool matches `tools.lock` SHA-256 |

Baselines are regenerated only by a human-signed commit, as your spec already requires. Every number from a vendor or blog in this report should be reproduced by B1–B4 and B8 before you rely on it.

## 5. Architecture

&#91;embedded content: pilot-to-production architecture · 3 wrapped scanners, 3 built components\]

Read top to bottom: wrapped scanners emit candidates, the Vault redacts them, the judge sees only redacted fragments plus safe features, and triage sets priority by rule. Four narrow interfaces keep every part replaceable:

- `Detector.scan(chunk) -> list[Candidate]` for Betterleaks, OSV-Scanner, Presidio, later GLiNER.
- `Vault.redact(candidates) -> RedactedFragment` returns the token and the safe features.
- `Judge.decide(fragment, features) -> Verdict` is the only place a model is called.
- `Triage.rank(findings) -> findings` applies the priority table and clustering.

## 6. Widened technical specification

The original spec is sound in shape; these are the corrections and additions, ordered by how much they change the build. Section numbers refer to your original document.

**A. Corrections**

| # | Original | Problem | New rule |
| --- | --- | --- | --- |
| 1 | §4 T1: “confidence = 1.0, never overridden by AI” | Pattern-only and entropy hits are not certain. Published benchmarks show gitleaks-class precision in the [29–46% range](https://github.com/AISolutionLabs/secret-scanner/releases/tag/v1.1.0) on labeled repos (vendor numbers; re-measure) | Split T1: **T1a verified** (checksum or liveness passed, 1.0, never downgraded), **T1b pattern** (0.6–0.9), **T1c entropy** (0.3–0.6). Only T1a is immune to the judge |
| 2 | §4 T3 trigger: `0.4 ≤ c ≤ 0.75` | Anything below 0.4 is never judged; T1b hits above 0.75 are never judged either | Make the band per-class and config-driven; benchmark B7 picks it |
| 3 | §5: judge sees redacted fragment only | A token like `WORKING_x_9f3` hides prefix, length, charset, entropy: the signals that separate a key from a placeholder | Redaction emits **safe features** beside the token: `prefix_class`, `length`, `charset`, `entropy_bucket`, `checksum_ok`, `var_name`, `is_placeholder_like` |
| 4 | §6.2: exact-version re-check “mandatory” | A name+version query to OSV already applies affected ranges; the re-check mainly guards commit-based and range edge cases | Query by purl+version; keep the re-check as a regression test (B9), not a runtime step |
| 5 | §3 `status` lacks `needs_review`, used in §4 | Inconsistent enum | Add `needs_review`, `suppressed`; add `rule_id`, `source_tool`, `fingerprint`, `first_seen_commit` |
| 6 | §10 severities vs §3 P0–P3 | Two scales | Map explicitly: Critical→P0, High→P1, Medium→P2, Low→P3; policy acts on P-level |
| 7 | §4 T3 “hundreds of ms” | True with a GPU; on CPU a 4–8B model with a 300-token prompt is more likely 1–5 s (my estimate: measure it) | Budget 5 s per judge call on CPU; batch and cache by fingerprint |
| 8 | §7.2 “LLM evaluates each cluster” for priority | Not reproducible, hard to gate in CI | Priority = deterministic rule table; the LLM may move it one step with a logged reason, never across P0 |

**B. Missing from the spec**

- **Prompt injection against the judge.** Scanned code is attacker-controlled text. Wrap fragments in delimiters, use grammar-constrained JSON, ignore free text in the output, and let the judge only lower confidence on T1b/T1c, never on T1a. Gate B6.
- **Hostile input handling.** Size, depth and time limits; archive bombs; symlink and path-traversal checks; scan in a container without network.
- **Vault key management.** Key from an env-provided secret or `age`/KMS, never stored beside `vault_entries`; per-scan data key; 96-bit random nonce per record; TTL purge job; append-only `audit_log` (who restored which token, when, why).
- **Git history and diffs.** Decide explicitly: PR checks scan the diff plus touched files; a scheduled job scans history. A secret removed in a later commit is still live.
- **Suppression.** `.sentinel.yml` with rule, fingerprint, reason, owner, expiry date. Expired suppressions reopen findings.
- **Output formats.** SARIF 2.1.0 for GitHub code scanning and IDEs; JSON for your board.
- **Malicious packages.** OSV exposes an OpenSSF malicious-package feed; flag these as P0, separate from CVEs.
- **More ecosystems.** Composer, NuGet, Dart/Pub come free with OSV-Scanner; drop the hard-coded `ecosystem` literal in `Finding`.
- **Offline operation.** Mirror OSV data, CISA KEV and EPSS daily to local storage so the “everything local” claim holds for dependency data too.
- **Model licensing and provenance.** Record model name, hash and license per judge version; Llama-family licenses carry use restrictions, Qwen models are mostly Apache-2.0 (check each).
- **Auth and RBAC for the board and Copilot.** Analysts see restored originals; engineers see redacted spans only.
- **Metrics.** Per-run precision/recall on the corpus, judge-vs-human agreement, scan latency, queue depth, vault restore counts.
- **Dataset governance.** Keep license and provenance next to every corpus item; do not commit unlicensed data, fetch it on demand.

**C. Revised data contract (changes only)**

```python
class Finding(BaseModel):
    finding_id: str
    fingerprint: str                 # stable: sha256(rule_id|path|redacted-span-hash)
    source_tool: str                 # "betterleaks" | "osv-scanner" | "presidio" | ...
    rule_id: str
    kind: Literal["content", "dependency", "malicious_package"]
    tier: Literal["T1a", "T1b", "T1c", "T2", "T3", "OSV"]
    status: Literal["open", "needs_review", "triaged", "fp", "tp", "fixed", "suppressed"]
    features: dict[str, str | int | float | bool]   # safe features from the Vault
    ecosystem: str | None            # free string, from OSV
    locations: list[Location]        # replaces single file/line fields
    priority_reason: list[str]       # rule ids that produced the priority
```

**D. Budgets**

| Operation | Budget | Note |
| --- | --- | --- |
| Pre-commit T1 on staged diff | under 1 s | Betterleaks only |
| T1 per 1,000 files | under 10 s | Wrapped scanner |
| Judge call | under 5 s on CPU, under 1 s on GPU | Measured in B11 |
| Full PR scan, 50 changed files | under 90 s | T1 + T2 + deps + judge on grey zone |
| Dependency scan, one repo | under 20 s | Offline OSV mirror |

## 7. Two-week pilot plan

The pilot is a CLI vertical slice that proves the thesis, “find, redact, judge locally, report, and never regress on a corpus”, in 10 working days. It is deliberately not a service, a board or a Postgres deployment. Assumptions: one developer with an AI coding assistant, a 16 GB laptop, CPU-only inference.

| Day | Build | Done when |
| --- | --- | --- |
| 1 | Repo from the draft, `tools.lock` with pinned Betterleaks, Gitleaks, TruffleHog, OSV-Scanner; `make tools` verifies SHA-256 | B12 passes; `sentinel --version` runs |
| 2 | Benchmark harness: planted-secrets generator, clean-repo fetch, CredData subset (about 20 repos) fetch script | Baseline table for Betterleaks vs Gitleaks vs TruffleHog (B1–B4) committed |
| 3 | `Finding` v2 contracts, Betterleaks adapter, fingerprinting, SARIF writer | Adapter output validates against schema; B3 green |
| 4 | Vault: tokenization, safe features, AES-GCM, SQLite, audit log | B5 canary test green over a 100-file fixture |
| 5 | OSV-Scanner adapter, KEV enrichment, dependency findings | B8 green on lockfile fixtures; B9 differential run |
| 6 | llama.cpp server wrapper, grammar-constrained judge, prompt v1, two candidate models | Judge returns valid JSON on 100% of calls; first B7 numbers |
| 7 | Triage rules: dedupe by fingerprint, cluster across files, priority table, explanations from templates | Same secret in 5 files becomes 1 finding with 5 locations |
| 8 | Presidio detector (T2, PII only), test-fixture context rules | B10 report generated |
| 9 | Injection set and B6; judge may only lower T1b/T1c; model pick; policy file (block/warn/report) | B6 exactly 0 flips |
| 10 | HTML report, GitHub Action (PR check) and pre-commit hook, README, demo on two real repos of yours | `make bench` green in CI; 15-minute demo works from a clean clone |

**Pilot exit criteria**

1. B3, B5, B6, B8, B12 pass; B1–B4, B7, B10 produce baselines.
2. A full scan of a 1,000-file repo finishes in under 2 minutes on the laptop.
3. One written page: what the baseline numbers say about the wrapped tools, and which spec items change.

**What is cut from the pilot, on purpose:** web board and Copilot, PostgreSQL and MinIO, Redis/RQ or Kafka, GLiNER or DistilBERT, fingerprint index, fine-tuning, policy rings, IDE plugin. **Slip rule:** if day 6 is not done by day 7, drop Presidio (day 8) and keep the judge, because the judge plus Vault is the part nobody else ships.

## 8. Six-month plan

The 26 weeks hold your original seven phases, regrouped so the pilot absorbs the cheap parts of phases 0, 1, 3 and 4 and every later phase ends at a measurable gate.

&#91;embedded content: six-month roadmap · 7 phases, 26 weeks, 1 gate per phase\]

| Phase | Weeks | Scope | Gate to leave the phase |
| --- | --- | --- | --- |
| Pilot | 1–2 | CLI slice in section 7 | B3, B5, B6, B8, B12 green; baselines recorded |
| Harden T1, CI gate | 3–6 | Corpus v1 from CredData splits plus your repos, signed baselines, B1/B2 in CI, pre-commit hook, GitHub Action, `.sentinel.yml` suppressions, SARIF | No-regression gate live on `main`; two real repos scanned weekly |
| T2, triage, board | 7–10 | PostgreSQL, FastAPI and HTMX board, FP/TP buttons, PII model chosen by B10, clustering, priority table, Vault audit log | B4 and B10 gated; time-to-triage per finding measured on your repos |
| Production judge | 11–14 | Model and quantization pinned, prompt versioning, cache by fingerprint, explanations, growing injection set | B6 and B7 gated; judge never blocks unless T1a |
| Dependency intel | 15–18 | KEV and EPSS offline mirrors, reachability, malicious-package flag, cross-repo dedupe | B8 and B9 gated; 10 repos scanned inside budget |
| Fingerprint, Copilot | 19–22 | SimHash index, read-only Copilot, feedback-to-corpus pipeline, DistilBERT or judge fine-tune CLI | Mutated-function recall at the target you set; Copilot passes B5 |
| Hardening, rollout | 23–26 | Red-team, incremental diff scans, policy-as-code, rings canary → team → org, docs, packaging | Canary ring clean for two weeks; v1.0 tagged |

**Clarifications to the original plan**

- Phase durations in your spec sum to 22–32 weeks plus a 2-week foundation; 26 weeks only works if the pilot absorbs wrapper work. Expect slip, not savings.
- **Cut order if you fall behind:** Copilot, fine-tune CLI, fingerprint index, policy rings. Never cut B5, B6 or the corpus gate: they are the product’s claim.
- The MVP in your spec (phases 0–2: secrets, PII, clustering, explanations) becomes weeks 1–10 here, and it ships with the judge from week 2, which is earlier than your original order.
- **Solo with AI help:** let the assistant write adapters, fixtures and generators; write and review the Vault, the judge prompt, the priority table and every gate yourself. Those are where a silent error is expensive.
- **If a teammate appears:** split along the adapter boundary. One person owns detectors and benchmarks (B1–B4, B8–B10), the other owns Vault, judge and triage (B5–B7). Add the board owner only after week 10.

## 9. Risks and open questions

The biggest risks are wrapped-tool supply chain, judge manipulation, and a corpus that flatters the system. Each has a named check or mitigation.

| Risk | Likelihood / impact | Mitigation |
| --- | --- | --- |
| A wrapped scanner ships a malicious release (as Trivy did in March 2026) | Medium / high | `tools.lock` pins version and SHA-256, B12 in CI, scanners run in a no-network container |
| Attacker comments steer the judge to “safe” | High / high | Grammar-constrained JSON, judge cannot touch T1a, B6 gate, free text ignored |
| Benchmarks overfit: tuned on CredData, evaluated on CredData | High / medium | Hold out repos, never tune on the held-out split; add your own repos as a private set |
| Vendor benchmark numbers do not reproduce | High / low | Treat as hints; B1–B4 and B8 are the source of truth |
| CPU judge too slow for PRs | Medium / medium | Judge only the grey zone, cache by fingerprint, smaller model, optional GPU box |
| Vault leaks through logs, exceptions or Copilot | Medium / high | B5 canary test over logs and API responses, structured logging with a redaction filter |
| Scope creep, solo | High / high | Pilot cut list; each phase ends at a gate; nothing starts before the previous gate passes |
| Dataset licensing | Medium / medium | Fetch-on-demand scripts, license column in the corpus table, private use only where unlicensed |
| Betterleaks is young and may change rules or CLI | Medium / low | Adapter boundary, Gitleaks kept as fallback and baseline |

**Open questions for you**

- Which languages and repo hosts are in the first real target (GitHub, GitLab, self-hosted)?
- Do you have a reference set of proprietary code to fingerprint, and how large?
- Is there a GPU anywhere in the target environment?
- Who restores originals from the Vault, and who audits that?
- Is live-secret verification against providers ever allowed, given the “local only” rule?
