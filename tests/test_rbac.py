"""RBAC, hash-chained audit log and key custody (Q-006, Q-007, Q-010; gate B15)."""
import os, stat, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sentinel import cli  # noqa: E402
from sentinel.vault import GENESIS, Vault, decrypt_keyfile, encrypt_keyfile, generate_key  # noqa: E402

SECRET = "hunter2hunter2"


def fresh_vault(tmp_path):
    v = Vault(generate_key(), "t1", db=str(tmp_path / "vault.sqlite3"))
    return v, v.tokenize(SECRET)


def audit_rows(v):
    return list(v.db.execute("SELECT ts, actor, role, action, token, reason, prev_hash, entry_hash FROM audit_log"))


# -- roles -------------------------------------------------------------------

def test_analyst_restore_works_and_audits_role_plus_reason_verbatim(tmp_path):
    v, tok = fresh_vault(tmp_path)
    out = v.restore(tok, actor="ana", reason="cert case 42: verify exposure", role="analyst")
    assert out == SECRET
    rows = [r for r in audit_rows(v) if r[3] == "restore"]
    assert rows and rows[0][2] == "analyst" and rows[0][5] == "cert case 42: verify exposure"


def test_engineer_restore_refused_no_plaintext_and_audited(tmp_path):
    v, tok = fresh_vault(tmp_path)
    with pytest.raises(PermissionError, match="may not restore"):
        v.restore(tok, actor="eng", reason="trying my luck", role="engineer")
    assert audit_rows(v)[-1][3] == "restore_denied" and audit_rows(v)[-1][2] == "engineer"
    assert all("hunter2" not in str(r) for r in audit_rows(v))


def test_auditor_restore_refused_but_can_verify_chain(tmp_path):
    v, tok = fresh_vault(tmp_path)
    with pytest.raises(PermissionError):
        v.restore(tok, actor="aud", reason="read-only role", role="auditor")
    assert v.verify_chain() == (True, "")


def test_unknown_role_and_empty_reason_are_refused_and_audited(tmp_path):
    v, tok = fresh_vault(tmp_path)
    with pytest.raises(PermissionError):
        v.restore(tok, actor="x", reason="r", role="root")
    with pytest.raises(ValueError, match="--reason is required"):
        v.restore(tok, actor="x", reason="  ", role="analyst")
    assert sum(1 for r in audit_rows(v) if r[3] == "restore_denied") == 2


# -- hash chain ----------------------------------------------------------------

def test_chain_links_and_verifies(tmp_path):
    v, tok = fresh_vault(tmp_path)
    v.restore(tok, actor="ana", reason="r1", role="analyst")
    with pytest.raises(KeyError):
        v.restore("WORKING_t1_nope", actor="ana", reason="r2", role="analyst")
    rows = audit_rows(v)
    assert rows[0][6] == GENESIS
    for prev_row, cur in zip(rows, rows[1:]):
        assert cur[6] == prev_row[7]                       # prev_hash links to previous entry_hash
    ok, problem = v.verify_chain()
    assert ok and problem == ""


def test_chain_detects_tampering(tmp_path):
    v, tok = fresh_vault(tmp_path)
    v.restore(tok, actor="ana", reason="r1", role="analyst")
    v.db.execute("UPDATE audit_log SET reason='rewritten' WHERE rowid=1"); v.db.commit()
    ok, problem = v.verify_chain()
    assert not ok and "entry_hash mismatch" in problem


def test_chain_detects_deleted_entry(tmp_path):
    # NOTE: a hash chain cannot detect truncation of the TAIL (nothing anchors the head);
    # deleting a middle/first entry breaks linkage and must be caught.
    v, tok = fresh_vault(tmp_path)
    v.restore(tok, actor="ana", reason="r1", role="analyst")
    v.purge_expired()                                        # second audited action
    with pytest.raises(KeyError):
        v.restore("WORKING_t1_nope", actor="ana", reason="r2", role="analyst")
    assert v.db.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 2
    v.db.execute("DELETE FROM audit_log WHERE rowid=1"); v.db.commit()
    ok, problem = v.verify_chain()
    assert not ok


def test_legacy_audit_log_is_migrated_to_a_chain(tmp_path):
    """A pre-RBAC vault DB keeps its history readable and chained."""
    import sqlite3, time
    dbp = tmp_path / "legacy.sqlite3"
    con = sqlite3.connect(dbp)
    con.execute("CREATE TABLE audit_log(ts REAL, actor TEXT, action TEXT, token TEXT, reason TEXT)")
    con.execute("INSERT INTO audit_log VALUES(?,?,?,?,?)", (time.time(), "old", "restore", "WORKING_old_1", "old"))
    con.commit(); con.close()
    v = Vault(generate_key(), "m", db=str(dbp))
    ok, problem = v.verify_chain()
    assert ok and problem == ""
    assert v.audit_rows()[0][2] == ""                       # role backfilled empty


# -- key custody -----------------------------------------------------------------

def test_keyfile_roundtrip_and_wrong_passphrase(tmp_path):
    key = generate_key()
    blob = encrypt_keyfile(key, "correct horse battery staple")
    assert decrypt_keyfile(blob, "correct horse battery staple") == key
    with pytest.raises(ValueError, match="wrong passphrase"):
        decrypt_keyfile(blob, "wrong")


def test_scan_with_persisted_db_leaks_no_key_or_secret_material(tmp_path):
    """B15 property: no key material and no raw secret in the vault work-dir tree."""
    key = generate_key()
    dbp = tmp_path / "vault.sqlite3"
    v = Vault(key, "prop", db=str(dbp))
    tok = v.tokenize(SECRET)
    blob = dbp.read_bytes()
    assert SECRET.encode() not in blob and key not in blob  # plaintext and master key absent
    assert tok.encode() in blob                             # the redaction token is there (safe)


def test_cli_init_key_writes_mode_0600_and_restores(tmp_path, monkeypatch, capsys):
    """init-key -> scan persists tokens under that key -> analyst restores via --keyfile."""
    monkeypatch.setenv("SENTINEL_KEY_PASSPHRASE", "pp")
    monkeypatch.delenv("SENTINEL_VAULT_KEY", raising=False)
    kf = tmp_path / "vault-key.age"
    assert cli.main(["init-key", "--out", str(kf)]) == 0
    assert stat.S_IMODE(kf.stat().st_mode) == 0o600
    key = decrypt_keyfile(kf.read_bytes(), "pp")            # the key inside the keyfile
    dbp = tmp_path / "vault.sqlite3"
    v = Vault(key, "t2", db=str(dbp))                       # simulate a scan that persisted tokens
    tok = v.tokenize(SECRET)
    # restore reads the key FROM THE KEYFILE (SENTINEL_VAULT_KEY is unset); passphrase via env
    # (the non-interactive path; interactive prompts fall back to getpass)
    assert cli.main(["restore", tok, "--role", "analyst", "--reason", "rbac demo",
                     "--keyfile", str(kf), "--db", str(dbp)]) == 0
    assert SECRET in capsys.readouterr().out


def test_cli_restore_role_enforcement_and_audit(tmp_path, monkeypatch, capsys):
    key = generate_key()
    monkeypatch.setenv("SENTINEL_VAULT_KEY", key.hex())
    monkeypatch.setenv("SENTINEL_VAULT_DB", str(tmp_path / "vault.sqlite3"))
    v = Vault(key, "t3", db=str(tmp_path / "vault.sqlite3"))
    tok = v.tokenize(SECRET)
    # engineer: refused, no plaintext anywhere in stdout
    assert cli.main(["restore", tok, "--role", "engineer", "--reason", "curiosity"]) == 3
    assert "hunter2" not in capsys.readouterr().out
    # analyst: works, reason verbatim in the log
    assert cli.main(["restore", tok, "--role", "analyst", "--reason", "cert case 7"]) == 0
    assert SECRET in capsys.readouterr().out
    # auditor cannot restore either; audit access works and chain verifies
    assert cli.main(["restore", tok, "--role", "auditor", "--reason", "nope"]) == 3
    assert cli.main(["audit", "view", "--role", "auditor", "--db", str(tmp_path / "vault.sqlite3")]) == 0
    assert cli.main(["audit", "verify", "--role", "auditor", "--db", str(tmp_path / "vault.sqlite3")]) == 0
    # audit access denied without the auditor role
    assert cli.main(["audit", "view", "--role", "engineer", "--db", str(tmp_path / "vault.sqlite3")]) == 2


def test_cli_restore_requires_reason(tmp_path, monkeypatch, capsys):
    key = generate_key()
    monkeypatch.setenv("SENTINEL_VAULT_KEY", key.hex())
    monkeypatch.setenv("SENTINEL_VAULT_DB", str(tmp_path / "vault.sqlite3"))
    assert cli.main(["restore", "WORKING_x_1", "--role", "analyst", "--reason", ""]) == 2
