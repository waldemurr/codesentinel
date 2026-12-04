"""Vault: tokenize secrets, keep originals AES-GCM encrypted, audit every restore.

Key handling: pass a 32-byte key (from env/KMS/age). Never store the key beside the DB.
Delta day 4 / gate B15: the audit_log is hash-chained and append-only; restore is
role-gated (engineer: no restore; analyst: restore with a mandatory reason; auditor:
read + chain-verify only) and the master key lives in an encrypted keyfile generated
customer-side by `sentinel init-key` — the vendor never holds it.
"""
from __future__ import annotations
import hashlib, hmac, os, secrets, sqlite3, time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import log_filter

GENESIS = "0" * 64
KEYFILE_MAGIC = b"SENTINEL-KEY-1\n"
KEYFILE_KDF = {"n": 1 << 15, "r": 8, "p": 1}

ROLES = ("engineer", "analyst", "auditor")
ROLE_CAN_RESTORE = frozenset({"analyst"})
ROLE_CAN_READ_AUDIT = frozenset({"auditor", "analyst"})

SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_entries(token TEXT PRIMARY KEY, scan_id TEXT, nonce BLOB, blob BLOB,
  secret_hmac TEXT, created_at REAL, expires_at REAL);
CREATE TABLE IF NOT EXISTS audit_log(ts REAL, actor TEXT, role TEXT, action TEXT, token TEXT,
  reason TEXT, prev_hash TEXT, entry_hash TEXT);
"""


def _entry_hash(prev: str, ts: float, actor: str, role: str, action: str, token: str, reason: str) -> str:
    payload = "|".join([prev, f"{ts:.6f}", actor, role, action, token, reason])
    return hashlib.sha256(payload.encode()).hexdigest()


class Vault:
    def __init__(self, key: bytes, scan_id: str, db: str = ":memory:", ttl_s: int = 24 * 3600):
        if len(key) != 32:
            raise ValueError("vault key must be 32 bytes")
        self._aes, self._mac_key = AESGCM(key), hashlib.sha256(b"mac" + key).digest()
        self.scan_id, self.ttl_s = scan_id, ttl_s
        self.db = sqlite3.connect(db)
        self.db.executescript(SCHEMA)
        self._migrate_legacy()
        self._cache: dict[str, str] = {}
        self._raw_tokens: dict[str, str] = {}   # raw -> token, memory only (never persisted)
        log_filter.register(self)               # logs are redacted against every live vault (Q-003)

    def _migrate_legacy(self) -> None:
        """Pre-RBAC audit_log rows (no role/hash columns): add the columns and chain them
        in rowid order so verify_chain() holds across the upgrade."""
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(audit_log)")}
        for col in ("role", "prev_hash", "entry_hash"):
            if col not in cols:
                self.db.execute(f"ALTER TABLE audit_log ADD COLUMN {col} TEXT")
                if col == "role":
                    self.db.execute("UPDATE audit_log SET role='' WHERE role IS NULL")
        if "prev_hash" in cols:
            return
        prev = GENESIS
        for row in self.db.execute("SELECT rowid, ts, actor, action, token, reason FROM audit_log ORDER BY rowid"):
            rid, ts, actor, action, token, reason = row
            eh = _entry_hash(prev, ts, actor, "", action, token, reason)
            self.db.execute("UPDATE audit_log SET role=?, prev_hash=?, entry_hash=? WHERE rowid=?",
                            ("", prev, eh, rid))
            prev = eh
        self.db.commit()

    # -- chain ------------------------------------------------------------

    def _append_audit(self, actor: str, role: str, action: str, token: str, reason: str) -> str:
        prev = self.db.execute("SELECT entry_hash FROM audit_log ORDER BY rowid DESC LIMIT 1").fetchone()
        prev = prev[0] if prev else GENESIS
        ts = time.time()
        eh = _entry_hash(prev, ts, actor, role, action, token, reason)
        self.db.execute("INSERT INTO audit_log(ts, actor, role, action, token, reason, prev_hash, entry_hash) "
                        "VALUES(?,?,?,?,?,?,?,?)", (ts, actor, role, action, token, reason, prev, eh))
        self.db.commit()
        return eh

    def verify_chain(self) -> tuple[bool, str]:
        """Recompute the whole hash chain. Returns (ok, first_problem)."""
        prev = GENESIS
        for rid, ts, actor, role, action, token, reason, p, eh in self.db.execute(
                "SELECT rowid, ts, actor, role, action, token, reason, prev_hash, entry_hash "
                "FROM audit_log ORDER BY rowid"):
            if p != prev:
                return False, f"entry {rid}: prev_hash does not link (expected {prev[:12]}…, got {str(p)[:12]}…)"
            want = _entry_hash(prev, ts, actor, role or "", action, token, reason)
            if eh != want:
                return False, f"entry {rid}: entry_hash mismatch (row tampered or reordered)"
            prev = eh
        return True, ""

    # -- tokenize / redact --------------------------------------------------

    def secret_hash(self, raw: str) -> str:
        """Keyed hash: stable reference for dedupe, not guessable for weak secrets."""
        return hmac.new(self._mac_key, raw.encode(), hashlib.sha256).hexdigest()[:32]

    def tokenize(self, raw: str) -> str:
        h = self.secret_hash(raw)
        if h in self._cache:                       # same secret -> same token within the scan
            return self._cache[h]
        token = f"WORKING_{self.scan_id}_{secrets.token_hex(4)}"
        nonce = os.urandom(12)
        blob = self._aes.encrypt(nonce, raw.encode(), token.encode())   # token bound as AAD
        now = time.time()
        self.db.execute("INSERT INTO vault_entries VALUES(?,?,?,?,?,?,?)",
                        (token, self.scan_id, nonce, blob, h, now, now + self.ttl_s))
        self.db.commit()
        self._cache[h] = token
        self._raw_tokens[raw] = token
        return token

    def redact(self, text: str) -> str:
        """Replace every secret this vault has seen with its WORKING_* token. Used by the
        log filter (Q-003): plaintext can reach a sink only via a code path that skipped us."""
        for raw, token in list(self._raw_tokens.items()):
            if raw and raw in text:
                text = text.replace(raw, token)
        return text

    def redact_line(self, line: str, secrets_in_line: list[str]) -> str:
        for s in sorted(set(secrets_in_line), key=len, reverse=True):
            if s:
                line = line.replace(s, self.tokenize(s))
        return line

    # -- restore (the only path to plaintext; always audited) ---------------

    def restore(self, token: str, actor: str, reason: str, role: str = "analyst") -> str:
        """Trusted context only (analyst UI). Always audited, even on failure.
        Role-gated per B15: engineer/auditor restores are refused with no plaintext."""
        if role not in ROLES:
            self._append_audit(actor, role, "restore_denied", token, reason)
            raise PermissionError(f"unknown role {role!r}; must be one of {ROLES}")
        if not (reason or "").strip():
            self._append_audit(actor, role, "restore_denied", token, "")
            raise ValueError("a non-empty --reason is required for restore")
        if role not in ROLE_CAN_RESTORE:
            self._append_audit(actor, role, "restore_denied", token, reason)
            raise PermissionError(f"role {role!r} may not restore plaintext (analyst only)")
        row = self.db.execute("SELECT nonce, blob, expires_at FROM vault_entries WHERE token=?", (token,)).fetchone()
        ok = bool(row) and row[2] > time.time()
        self._append_audit(actor, role, "restore" if ok else "restore_denied", token, reason)
        if not ok:
            raise KeyError("unknown or expired token")
        return self._aes.decrypt(row[0], row[1], token.encode()).decode()

    def audit_rows(self, limit: int = 100) -> list[tuple]:
        return list(self.db.execute(
            "SELECT ts, actor, role, action, token, reason FROM audit_log ORDER BY rowid DESC LIMIT ?",
            (limit,)))

    def purge_expired(self) -> int:
        cur = self.db.execute("DELETE FROM vault_entries WHERE expires_at < ?", (time.time(),))
        self.db.commit()
        return cur.rowcount


# -- master key custody (delta §6B: age-encrypted keyfile, analyst-held) ---------

def generate_key() -> bytes:
    return secrets.token_bytes(32)


def encrypt_keyfile(key: bytes, passphrase: str) -> bytes:
    """Passphrase-encrypted master keyfile. Interim format until the age/KMS mechanics are
    decided (ledger hypothesis): scrypt(n=2^15, r=8, p=1, dklen=32) + AES-GCM, key bound to the header."""
    salt, nonce = os.urandom(16), os.urandom(12)
    wrap = hashlib.scrypt(passphrase.encode(), salt=salt, dklen=32, maxmem=64 * 2 ** 20, **KEYFILE_KDF)
    ct = AESGCM(wrap).encrypt(nonce, key, KEYFILE_MAGIC)
    n, r, p = KEYFILE_KDF["n"], KEYFILE_KDF["r"], KEYFILE_KDF["p"]
    return KEYFILE_MAGIC + salt + n.to_bytes(4, "big") + r.to_bytes(4, "big") + p.to_bytes(4, "big") + nonce + ct


def decrypt_keyfile(blob: bytes, passphrase: str) -> bytes:
    if not blob.startswith(KEYFILE_MAGIC):
        raise ValueError("not a sentinel keyfile")
    off = len(KEYFILE_MAGIC)
    salt, blob = blob[off:off + 16], blob[off + 16:]
    n, r, p = (int.from_bytes(blob[i:i + 4], "big") for i in range(0, 12, 4))
    nonce, ct = blob[12:24], blob[24:]
    wrap = hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=64 * 2 ** 20)
    try:
        return AESGCM(wrap).decrypt(nonce, ct, KEYFILE_MAGIC)
    except InvalidTag:
        raise ValueError("wrong passphrase or corrupted keyfile") from None
