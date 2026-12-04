# Quality process (Revision Delta 01)

The quality ledger — `docs/quality/ledger.yaml` — is the **only shared state** between the
quality agents and the humans. Every defect, hypothesis and decision lives there; nothing
lives only in chat, PR threads, or an agent's memory. This document defines the lifecycle,
the roles and the mechanics. The ledger header links here.

## What lives in the ledger

- **findings** — reproducible defects (`Q-NNN`, or `F-NN` carried over from the 2026-10-31
  security audit). A finding without a reproduction cannot exist: `status: open` is set by
  the auditor *only* with a failing test path or a command in `evidence`.
- **hypotheses** — things an agent believes but could not reproduce (open questions for
  pinning days, hardware-dependent behavior, licensing questions). Not findings; they never
  gate a release on their own.

## Roles

| Role | Who | May do |
|---|---|---|
| **Auditor** | quality agent / reviewer sweep | set `open` (with reproduction), add hypotheses, refine evidence/severity |
| **Fixer** | coding agent / developer | set `fix-proposed` (with `fix_commit` + `test`), set `rejected` when the reproduction does not fail |
| **Verifier** | separate agent / human | set `verified` after re-running the test on the fix commit; set `rejected` when the fix does not hold |
| **Human owner** | project owner | only a human may set `wontfix`; product decisions are recorded in `decision` |

A finding that was fixed before the ledger existed is `closed-prior`, with `decision`
pointing at the proof (commit, test, artifact).

## Lifecycle

```
auditor: reproducible? ──no──> hypotheses (question, module)
        │ yes
        ▼
      open  (evidence carries file:line + failing repro)
        │ fixer implements + commits
        ▼
  fix-proposed  (fix_commit + test filled in)
        │ verifier re-runs the test on that commit
        ▼
    verified  (verified_by filled in)          ── fix does not hold ──> rejected (decision says why)
```

Rules that must not be bent:

1. **`open` requires a reproduction.** `evidence` names either `tests/...::test_name` or a
   command that fails on `master` at `found_at`.
2. **`verified` is set only by the verifier**, and only after re-running the named test on
   the named commit. The fixer may never self-verify.
3. **`rejected` always carries a `decision`**: either the reproduction does not fail, or the
   fix does not hold. No silent drops.
4. **`wontfix` is a human call**, with the reason in `decision`. Agents route it through the
   human owner instead of deciding themselves.
5. **`needs_decision: true`** freezes a finding: a product/owner decision is required before
   any fix; the fix loop skips it.

## Mechanics

- **Validation**: `python scripts/ledger_check.py` — run locally and in CI after any ledger
  edit. It rejects schema violations, missing fields, and status transitions that skip the
  rules above.
- **Editing**: `python scripts/ledger_edit.py` — the only sanctioned writer. It preserves
  comments and key order (a raw `yaml.safe_dump` rewrite destroys them). `scripts/clean_ledger.py`
  normalizes formatting when noise accumulates.
- **Statuses after a fix batch**: the fixer sets `fix-proposed` entries in a follow-up
  `chore:` commit that references the fix commits — see `d8c7f61` for the shape.
- **Baselines are separate**: benchmark thresholds (`bench/gates.yaml`) and baseline results
  (`bench/baselines/`) are NOT the ledger; changing them requires a `Baseline-Signed-By:`
  commit trailer (AGENTS.md hard rule 4).

## How agents should work here

- Sweep the ledger first: `status: open` is the work queue; `hypotheses` are the question
  queue. Do not re-report what a `fix-proposed`/`verified` entry already covers.
- Never put raw secrets, vault DBs, or key material in the ledger, evidence, tests, or
  commits — the ledger is committed (hard rule 1 applies to it like everywhere else).
- A hypothesis that gets reproduced graduates to a finding (auditor sets `open` with the
  repro); one that gets disproven is deleted, with the reason in the commit message.
