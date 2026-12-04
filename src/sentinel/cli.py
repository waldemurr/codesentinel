from __future__ import annotations
import argparse, getpass, hashlib, os, secrets, shutil, stat, sys, tempfile, time
from pathlib import Path
from . import content as content_mod, intake as intake_mod, kev as kevmod, log_filter, modes, pipeline, policy, report
from .adapters import betterleaks, builtin, osv, presidio
from .judge import LlamaCppJudge
from .vault import (ROLES, ROLE_CAN_READ_AUDIT, ROLE_CAN_RESTORE,
                    Vault, decrypt_keyfile, encrypt_keyfile, generate_key)


def _load_key(args) -> bytes:
    """Master key from SENTINEL_VAULT_KEY (hex) or --keyfile + SENTINEL_KEY_PASSPHRASE."""
    if "SENTINEL_VAULT_KEY" in os.environ:
        return bytes.fromhex(os.environ["SENTINEL_VAULT_KEY"])
    if getattr(args, "keyfile", None):
        passphrase = os.environ.get("SENTINEL_KEY_PASSPHRASE") or getpass.getpass("keyfile passphrase: ")
        return decrypt_keyfile(open(args.keyfile, "rb").read(), passphrase)
    print("error: set SENTINEL_VAULT_KEY or pass --keyfile (create one with: sentinel init-key)",
          file=sys.stderr)
    raise SystemExit(2)


def _vault_db(args, default: str = "vault.sqlite3") -> str:
    return getattr(args, "db", None) or os.environ.get("SENTINEL_VAULT_DB", default)


def _scan_key() -> bytes:
    """Scan key: env-provided, else ephemeral (tokens are unrestorable after the process exits;
    persisted-DB deployments must set SENTINEL_VAULT_KEY or --keyfile to restore later)."""
    return bytes.fromhex(os.environ["SENTINEL_VAULT_KEY"]) if "SENTINEL_VAULT_KEY" in os.environ \
        else secrets.token_bytes(32)


def cmd_scan(a) -> int:
    t_start = time.time()
    vault = Vault(_scan_key(), scan_id=secrets.token_hex(3), db=os.environ.get("SENTINEL_VAULT_DB", ":memory:"))
    intake = intake_mod.Intake(workdir=tempfile.mkdtemp(prefix="sentinel-intake-"),
                               limits=intake_mod.DEFAULT_LIMITS)
    scan_dir = intake.extract(a.path)                  # the only way in (delta §5); quarantines on rejection
    rep = scan_dir.report
    src = Path(a.path)
    subset: set[str] | None = None                     # None == full mode: scan the whole tree
    state: dict = {"archives": {}, "repos": {}}
    st_path = modes.state_path(a.out, getattr(a, "state", None))
    tree: dict[str, str] | None = None
    if not rep.rejected:                               # a rejected archive never diffs or records
        if a.mode != "full":                           # full scans everything but still records state,
            state = modes.load_state(st_path)          # so an hourly incremental after a weekly full
        if a.mode == "incremental":                    # diffs against what the full run actually saw
            tree = modes.tree_hashes(scan_dir.path)
            if src.is_file():
                subset = modes.incremental_archive(state, src.name, rep.archive_sha256, tree)
            else:
                subset = modes.incremental_dir(state, str(src.resolve()), tree)
        elif a.mode == "history":
            if src.is_file():
                print("error: --mode history requires a git checkout (directory input)", file=sys.stderr)
                return 2
            repo_key = str(src.resolve())
            last = state["repos"].get(repo_key, {}).get("last_scan_commit")
            subset, head = modes.history_files(src, last)
    if subset is not None and not subset and not rep.rejected:
        if a.mode == "incremental":
            (modes.record_archive(state, src.name, rep.archive_sha256, tree) if src.is_file()
             else modes.record_dir(state, str(src.resolve()), tree or {}))
            modes.save_state(st_path, state)
        elif a.mode == "history":
            modes.record_dir(state, repo_key, {}, modes.git_head(src))
            modes.save_state(st_path, state)
        report.write_all([], a.out, intake=rep)
        print(f"{a.mode}: 0 changed files; nothing to scan -> {a.out}/", file=sys.stderr)
        return 0
    root = scan_dir.path
    if subset is not None:                             # stage only the changed files, same rel layout
        root = scan_dir.path.parent / (scan_dir.path.name + ".changed")
        for rel in sorted(subset):
            f = scan_dir.path / rel
            if f.is_file():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, root / rel)
    cands = builtin.scan(str(root)) if a.scanner == "builtin" \
        else betterleaks.scan(str(root), binary=a.scanner)
    if a.pii:
        cands += presidio.scan(str(root))   # T2 over the content subset; loud if [pii] extra missing
    deps = osv.scan(str(scan_dir.path)) if a.deps else []   # offline against feeds/; fails loudly without the mirror
    if a.deps:
        kevmod.enrich(deps, kevmod.load(a.kev))
    judge = LlamaCppJudge(a.judge_url) if a.judge == "llama" else None
    findings = pipeline.run(str(scan_dir.path), cands, deps, vault, judge,
                            intake_report=rep, max_judge_calls=policy.max_judge_calls(a.policy),
                            timings=rep.timings_s)   # B11: judge/pipeline latency lands in the report (Q-018)
    if not rep.rejected:                               # advance the state only after a completed scan
        if a.mode != "history":
            tree = tree or modes.tree_hashes(scan_dir.path)
            (modes.record_archive(state, src.name, rep.archive_sha256, tree) if src.is_file()
             else modes.record_dir(state, str(src.resolve()), tree))
        else:
            modes.record_dir(state, repo_key, {}, head)
        modes.save_state(st_path, state)
    if subset is not None and root != scan_dir.path:
        shutil.rmtree(root, ignore_errors=True)        # staged tree is scratch, same as the extract
    dep_coverage = content_mod.detect_dependency_ecosystems(scan_dir.path)
    dep_coverage["deps_requested"] = bool(a.deps)
    rep.timings_s["total_s"] = round(time.time() - t_start, 3)   # B11 end-to-end budget input
    report.write_all(findings, a.out, intake=rep, dep_coverage=dep_coverage)
    shutil.rmtree(scan_dir.path, ignore_errors=True)   # teardown: extracted tree wiped after scan
    code, counts = policy.decide(findings, policy.load(a.policy), a.branch)
    verdict = f"REJECTED: {rep.reject_reason}" if rep.rejected else f"{len(findings)} findings"
    subset_note = f", subset={len(subset)} file(s)" if subset is not None else ""
    print(f"{verdict} -> {a.out}/ ; mode={a.mode}{subset_note}; intake(files={rep.files_scanned}, "
          f"skipped={rep.files_skipped_oversize}, symlinks={rep.symlinks_seen}, nested={rep.nested_archives}, "
          f"judge_calls={rep.judge_calls}); actions: {counts}", file=sys.stderr)
    return 2 if rep.rejected else code


def cmd_init_key(a) -> int:
    """Generate the vault master key on THIS machine, wrapped in a passphrase keyfile.
    The vendor never receives the key (delta §6B); the file is mode 0600, never beside vault_entries."""
    passphrase = os.environ.get("SENTINEL_KEY_PASSPHRASE") or getpass.getpass("new keyfile passphrase: ")
    confirm = os.environ.get("SENTINEL_KEY_PASSPHRASE") or getpass.getpass("confirm passphrase: ")
    if passphrase != confirm:
        print("error: passphrases do not match", file=sys.stderr)
        return 2
    key = generate_key()
    blob = encrypt_keyfile(key, passphrase)
    out = open(a.out, "wb")                             # not atomic: keyfile is written once at install
    try:
        out.write(blob)
        out.flush()
        os.fsync(out.fileno())
    finally:
        out.close()
    os.chmod(a.out, stat.S_IRUSR | stat.S_IWUSR)        # 0600
    print(f"keyfile written: {a.out} (mode 0600); key fingerprint: "
          f"{hashlib.sha256(key).hexdigest()[:16]}")
    print("keep it outside the vault DB directory; the passphrase is known only to analysts.")
    return 0


def cmd_restore(a) -> int:
    if a.role not in ROLES:
        print(f"error: --role must be one of {ROLES}", file=sys.stderr)
        return 2
    if a.role not in ROLE_CAN_RESTORE:
        pass  # Vault.restore refuses + audits the attempt; no plaintext can be printed
    if not a.reason.strip():
        print("error: --reason is required for restore", file=sys.stderr)
        return 2
    vault = Vault(_load_key(a), scan_id="cli", db=_vault_db(a))
    try:
        plaintext = vault.restore(a.token, actor=os.environ.get("USER", "unknown"),
                                  reason=a.reason, role=a.role)
    except PermissionError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 3
    except (KeyError, ValueError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 3
    print(plaintext)                                    # ephemeral stdout output, never written
    return 0


def _require_audit_role(a) -> bool:
    if a.role not in ROLE_CAN_READ_AUDIT:
        print(f"error: audit access requires --role auditor (got {a.role!r})", file=sys.stderr)
        return False
    return True


def cmd_audit_view(a) -> int:
    if not _require_audit_role(a):
        return 2
    vault = Vault(_load_key(a), scan_id="cli", db=_vault_db(a))
    for ts, actor, role, action, token, reason in vault.audit_rows(a.limit):
        print(f"{ts:.0f}\t{actor}\t{role or '-'}\t{action}\t{token}\t{reason}")
    return 0


def cmd_audit_verify(a) -> int:
    if not _require_audit_role(a):
        return 2
    vault = Vault(_load_key(a), scan_id="cli", db=_vault_db(a))
    ok, problem = vault.verify_chain()
    if ok:
        print("audit chain ok")
        return 0
    print(f"audit chain BROKEN: {problem}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser("sentinel")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--out", default="sentinel-out")
    s.add_argument("--scanner", choices=["betterleaks", "gitleaks", "builtin"], default="betterleaks")
    s.add_argument("--deps", action="store_true", help="run OSV-Scanner offline against feeds/")
    s.add_argument("--pii", action="store_true", help="run the Presidio T2 PII detector over the content subset (needs the [pii] extra)")
    s.add_argument("--judge", choices=["none", "llama"], default="none")
    s.add_argument("--judge-url", default="http://127.0.0.1:8080")
    s.add_argument("--policy")
    s.add_argument("--branch", default="feature")
    s.add_argument("--mode", choices=["full", "incremental", "history"], default="full",
                   help="incremental: content-hash state, rescan of an unmodified archive scans 0 files; "
                        "history: git diff since last_scan_commit (directory inputs only)")
    s.add_argument("--state", help="scan-state file (default <out>/.sentinel_state.json; full mode ignores it)")
    s.add_argument("--kev", default="feeds/kev.json", help="local KEV mirror file (feeds/, fail-loud when --deps)")
    s.set_defaults(fn=cmd_scan)

    k = sub.add_parser("init-key", help="generate the vault master key as a passphrase-encrypted keyfile (mode 0600)")
    k.add_argument("--out", default="vault-key.age")
    k.set_defaults(fn=cmd_init_key)

    r = sub.add_parser("restore", help="restore plaintext for a WORKING_* token (analyst; audited)")
    r.add_argument("token")
    r.add_argument("--role", choices=ROLES, required=True)
    r.add_argument("--reason", required=True, help="why this restore is needed (stored verbatim in the audit log)")
    r.add_argument("--keyfile", help="encrypted master keyfile (else SENTINEL_VAULT_KEY env)")
    r.add_argument("--db", help="vault DB (default $SENTINEL_VAULT_DB or ./vault.sqlite3)")
    r.set_defaults(fn=cmd_restore)

    au = sub.add_parser("audit", help="auditor access to the append-only audit log")
    aus = au.add_subparsers(dest="audit_cmd", required=True)
    av = aus.add_parser("view")
    av.add_argument("--role", choices=ROLES, required=True)
    av.add_argument("--limit", type=int, default=100)
    av.add_argument("--keyfile")
    av.add_argument("--db")
    av.set_defaults(fn=cmd_audit_view)
    ay = aus.add_parser("verify")
    ay.add_argument("--role", choices=ROLES, required=True)
    ay.add_argument("--keyfile")
    ay.add_argument("--db")
    ay.set_defaults(fn=cmd_audit_verify)

    a = ap.parse_args(argv)
    log_filter.install(level=os.environ.get("SENTINEL_LOG_LEVEL", "WARNING"))  # Q-003: every sink redacted
    log_filter.disable_core_dumps()        # container sets ulimit -c 0; this covers host runs
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
