from __future__ import annotations
import argparse, getpass, hashlib, os, secrets, shutil, stat, sys, tempfile
from . import intake as intake_mod, kev as kevmod, pipeline, policy, report
from .adapters import betterleaks, builtin, osv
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
    vault = Vault(_scan_key(), scan_id=secrets.token_hex(3), db=os.environ.get("SENTINEL_VAULT_DB", ":memory:"))
    intake = intake_mod.Intake(workdir=tempfile.mkdtemp(prefix="sentinel-intake-"),
                               limits=intake_mod.DEFAULT_LIMITS)
    scan_dir = intake.extract(a.path)                  # the only way in (delta §5); quarantines on rejection
    rep = scan_dir.report
    cands = builtin.scan(str(scan_dir.path)) if a.scanner == "builtin" \
        else betterleaks.scan(str(scan_dir.path), binary=a.scanner)
    deps = osv.scan(str(scan_dir.path)) if a.deps else []   # offline against feeds/; fails loudly without the mirror
    if a.deps:
        kevmod.enrich(deps, kevmod.load(a.kev))
    judge = LlamaCppJudge(a.judge_url) if a.judge == "llama" else None
    findings = pipeline.run(str(scan_dir.path), cands, deps, vault, judge,
                            intake_report=rep, max_judge_calls=policy.max_judge_calls(a.policy))
    report.write_all(findings, a.out, intake=rep)
    shutil.rmtree(scan_dir.path, ignore_errors=True)   # teardown: extracted tree wiped after scan
    code, counts = policy.decide(findings, policy.load(a.policy), a.branch)
    verdict = f"REJECTED: {rep.reject_reason}" if rep.rejected else f"{len(findings)} findings"
    print(f"{verdict} -> {a.out}/ ; intake(files={rep.files_scanned}, skipped={rep.files_skipped_oversize}, "
          f"symlinks={rep.symlinks_seen}, nested={rep.nested_archives}, judge_calls={rep.judge_calls}); "
          f"actions: {counts}", file=sys.stderr)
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
    s.add_argument("--judge", choices=["none", "llama"], default="none")
    s.add_argument("--judge-url", default="http://127.0.0.1:8080")
    s.add_argument("--policy")
    s.add_argument("--branch", default="feature")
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
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
