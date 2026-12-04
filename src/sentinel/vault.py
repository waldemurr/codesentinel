"""Vault: tokenize secrets, keep originals AES-GCM encrypted, audit every restore.

Key handling: pass a 32-byte key (from env/KMS/age). Never store the key beside the DB.
"""
from __future__ import annotations
import hashlib, hmac, os, secrets, sqlite3, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_entries(token TEXT PRIMARY KEY, scan_id TEXT, nonce BLOB, blob BLOB,
  secret_hmac TEXT, created_at REAL, expires_at REAL);
CREATE TABLE IF NOT EXISTS audit_log(ts REAL, actor TEXT, action TEXT, token TEXT, reason TEXT);
"""


class Vault:
    def __init__(self, key: bytes, scan_id: str, db: str = ":memory:", ttl_s: int = 24 * 3600):
        if len(key) != 32:
            raise ValueError("vault key must be 32 bytes")
        self._aes, self._mac_key = AESGCM(key), hashlib.sha256(b"mac" + key).digest()
        self.scan_id, self.ttl_s = scan_id, ttl_s
        self.db = sqlite3.connect(db)
        self.db.executescript(SCHEMA)
        self._cache: dict[str, str] = {}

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
        return token

    def redact_line(self, line: str, secrets_in_line: list[str]) -> str:
        for s in sorted(set(secrets_in_line), key=len, reverse=True):
            if s:
                line = line.replace(s, self.tokenize(s))
        return line

    def restore(self, token: str, actor: str, reason: str) -> str:
        """Trusted context only (analyst UI). Always audited, even on failure."""
        row = self.db.execute("SELECT nonce, blob, expires_at FROM vault_entries WHERE token=?", (token,)).fetchone()
        ok = bool(row) and row[2] > time.time()
        self.db.execute("INSERT INTO audit_log VALUES(?,?,?,?,?)",
                        (time.time(), actor, "restore" if ok else "restore_denied", token, reason))
        self.db.commit()
        if not ok:
            raise KeyError("unknown or expired token")
        return self._aes.decrypt(row[0], row[1], token.encode()).decode()

    def purge_expired(self) -> int:
        cur = self.db.execute("DELETE FROM vault_entries WHERE expires_at < ?", (time.time(),))
        self.db.commit()
        return cur.rowcount
