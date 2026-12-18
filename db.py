"""
SQLite persistence layer for Parqet Portfolio Dashboard:
- Multi-user account management (first user automatically becomes Admin & disables open sign-ups)
- Hashed browser sessions (SHA-256 session token hashes with TTL)
- WebAuthn Passkeys / Touch ID credentials per user
- Per-user encrypted Parqet API credentials (Client ID, Redirect URI, OAuth tokens)
- Global Admin settings (open registration toggle & OIDC SSO provider configuration)
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import logging
import os
from pathlib import Path
import sqlite3
import time
from typing import Any, Iterator

from auth_crypto import decrypt_secret, encrypt_secret, hash_password, verify_password

logger = logging.getLogger("etf_dashboard.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0,
    passkey_enabled INTEGER NOT NULL DEFAULT 1,
    oidc_enabled INTEGER NOT NULL DEFAULT 0,
    oidc_subject TEXT NOT NULL DEFAULT '',
    parqet_client_id_enc TEXT NOT NULL DEFAULT '',
    parqet_redirect_uri TEXT NOT NULL DEFAULT '',
    parqet_access_token_enc TEXT NOT NULL DEFAULT '',
    parqet_refresh_token_enc TEXT NOT NULL DEFAULT '',
    parqet_expires_at REAL NOT NULL DEFAULT 0.0,
    language TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at REAL NOT NULL,
    created_at REAL NOT NULL,
    last_seen_at REAL NOT NULL DEFAULT 0.0,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS passkeys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    public_key_json TEXT NOT NULL,
    sign_count INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    last_used_at REAL NOT NULL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Database:
    """Thread-safe SQLite manager with transparent secret encryption at rest."""

    def __init__(self, db_path: Path, master_key: bytes) -> None:
        self.db_path = db_path
        self.master_key = master_key
        self._initialized = False

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        is_new = not self.db_path.exists()
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        if is_new:
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                return conn
        return conn

    def init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA_SQL)
            user_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            if "language" not in user_cols:
                conn.execute(
                    "ALTER TABLE users ADD COLUMN language TEXT NOT NULL DEFAULT ''"
                )
            session_cols = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(sessions)").fetchall()
            }
            for col_name, col_ddl in (
                ("last_seen_at", "REAL NOT NULL DEFAULT 0.0"),
                ("ip_address", "TEXT NOT NULL DEFAULT ''"),
                ("user_agent", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in session_cols:
                    conn.execute(
                        f"ALTER TABLE sessions ADD COLUMN {col_name} {col_ddl}"
                    )
            defaults = {
                "allow_registration": "true",
                "oidc_enabled": "false",
                "oidc_provider_name": "Single Sign-On (OIDC)",
                "oidc_issuer_url": "",
                "oidc_client_id": "",
                "oidc_client_secret_enc": "",
                "oidc_scopes": "openid profile email",
            }
            conn.execute("BEGIN IMMEDIATE")
            for k, v in defaults.items():
                conn.execute(
                    "INSERT OR IGNORE INTO system_settings (key, value) VALUES (?, ?)",
                    (k, v),
                )
            conn.execute("COMMIT")
            self._initialized = True
            logger.debug("SQLite-Datenbank initialisiert (%s).", self.db_path)
        finally:
            conn.close()

    def _ensure_ready(self) -> None:
        if not self._initialized or not self.db_path.exists():
            self.init_db()

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        self._ensure_ready()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _decrypt_safe(self, enc_val: str) -> str:
        if not enc_val:
            return ""
        try:
            return decrypt_secret(enc_val, self.master_key)
        except ValueError:
            logger.warning(
                "Entschlüsselung eines gespeicherten Geheimnisses fehlgeschlagen (Master-Key geändert oder ungültig)."
            )
            return ""

    def _row_to_user(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "email": str(row["email"] or ""),
            "password_hash": str(row["password_hash"]),
            "is_admin": bool(row["is_admin"]),
            "passkey_enabled": bool(row["passkey_enabled"]),
            "oidc_enabled": bool(row["oidc_enabled"]),
            "oidc_subject": str(row["oidc_subject"] or ""),
            "parqet_client_id": self._decrypt_safe(str(row["parqet_client_id_enc"] or "")),
            "parqet_redirect_uri": str(row["parqet_redirect_uri"] or ""),
            "parqet_access_token": self._decrypt_safe(
                str(row["parqet_access_token_enc"] or "")
            ),
            "parqet_refresh_token": self._decrypt_safe(
                str(row["parqet_refresh_token_enc"] or "")
            ),
            "parqet_expires_at": float(row["parqet_expires_at"] or 0.0),
            "language": str(row["language"] or ""),
            "created_at": float(row["created_at"]),
        }

    # --- Users & Registration ---

    def count_users(self) -> int:
        self._ensure_ready()
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"])
        finally:
            conn.close()

    def create_user(
        self,
        username: str,
        password: str,
        *,
        email: str = "",
        language: str = "",
        is_admin: bool | None = None,
        require_open_registration: bool = True,
    ) -> dict[str, Any]:
        self._ensure_ready()
        clean_user = username.strip()
        clean_email = email.strip().lower()
        clean_lang = language.strip().lower()[:8]
        pw_hash = hash_password(password)
        now = time.time()

        with self._transaction() as conn:
            count_row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            total_users = int(count_row["cnt"])

            if total_users == 0:
                effective_admin = True
                # Automatically turn off open registration once initial Admin is created
                conn.execute(
                    "INSERT OR REPLACE INTO system_settings (key, value) VALUES ('allow_registration', 'false')"
                )
            else:
                if require_open_registration:
                    reg_row = conn.execute(
                        "SELECT value FROM system_settings WHERE key = 'allow_registration'"
                    ).fetchone()
                    if not reg_row or reg_row["value"] != "true":
                        raise PermissionError("Die offene Benutzerregistrierung ist deaktiviert.")
                effective_admin = bool(is_admin)

            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (clean_user,)
            ).fetchone()
            if existing:
                raise ValueError("Benutzername ist bereits vergeben.")

            cur = conn.execute(
                """
                INSERT INTO users (username, email, password_hash, is_admin, language, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_user,
                    clean_email,
                    pw_hash,
                    1 if effective_admin else 0,
                    clean_lang,
                    now,
                ),
            )
            user_id = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row)

    def authenticate_password(self, username: str, password: str) -> dict[str, Any] | None:
        self._ensure_ready()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username.strip(),)
            ).fetchone()
        finally:
            conn.close()
        if not row:
            return None
        user = self._row_to_user(row)
        if not verify_password(password, user["password_hash"]):
            return None
        return user

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        self._ensure_ready()
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return self._row_to_user(row) if row else None
        finally:
            conn.close()

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        self._ensure_ready()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username.strip(),)
            ).fetchone()
            return self._row_to_user(row) if row else None
        finally:
            conn.close()

    def list_users(self) -> list[dict[str, Any]]:
        self._ensure_ready()
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT u.*, (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count
                FROM users u ORDER BY u.id ASC
                """
            ).fetchall()
            result = []
            for r in rows:
                u = self._row_to_user(r)
                result.append(
                    {
                        "id": u["id"],
                        "username": u["username"],
                        "email": u["email"],
                        "is_admin": u["is_admin"],
                        "passkey_enabled": u["passkey_enabled"],
                        "passkey_count": int(r["passkey_count"]),
                        "oidc_enabled": u["oidc_enabled"],
                        "oidc_linked": bool(u["oidc_subject"]),
                        "parqet_connected": bool(
                            u["parqet_access_token"] or u["parqet_refresh_token"]
                        ),
                        "created_at": u["created_at"],
                    }
                )
            return result
        finally:
            conn.close()

    def delete_user(self, target_user_id: int) -> bool:
        self._ensure_ready()
        conn = self._connect()
        try:
            cur = conn.execute("DELETE FROM users WHERE id = ?", (target_user_id,))
            return cur.rowcount > 0
        finally:
            conn.close()

    def update_user_preferences(
        self,
        user_id: int,
        *,
        email: str | None = None,
        language: str | None = None,
        passkey_enabled: bool | None = None,
        oidc_enabled: bool | None = None,
        unlink_oidc: bool = False,
        parqet_client_id: str | None = None,
        parqet_redirect_uri: str | None = None,
    ) -> dict[str, Any]:
        with self._transaction() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if not row:
                raise KeyError("Benutzer nicht gefunden.")

            current = self._row_to_user(row)
            new_email = current["email"] if email is None else email.strip().lower()
            new_lang = (
                current["language"]
                if language is None
                else language.strip().lower()[:8]
            )
            new_pk_enabled = (
                current["passkey_enabled"] if passkey_enabled is None else passkey_enabled
            )
            new_oidc_enabled = (
                current["oidc_enabled"] if oidc_enabled is None else oidc_enabled
            )
            new_oidc_sub = "" if unlink_oidc else current["oidc_subject"]

            new_client_id = (
                current["parqet_client_id"]
                if parqet_client_id is None
                else parqet_client_id.strip()
            )
            new_redirect_uri = (
                current["parqet_redirect_uri"]
                if parqet_redirect_uri is None
                else parqet_redirect_uri.strip()
            )
            client_id_changed = (
                parqet_client_id is not None
                and new_client_id != current["parqet_client_id"]
            )

            conn.execute(
                """
                UPDATE users
                SET email = ?,
                    language = ?,
                    passkey_enabled = ?,
                    oidc_enabled = ?,
                    oidc_subject = ?,
                    parqet_client_id_enc = ?,
                    parqet_redirect_uri = ?
                WHERE id = ?
                """,
                (
                    new_email,
                    new_lang,
                    1 if new_pk_enabled else 0,
                    1 if new_oidc_enabled else 0,
                    new_oidc_sub,
                    encrypt_secret(new_client_id, self.master_key) if new_client_id else "",
                    new_redirect_uri,
                    user_id,
                ),
            )
            if client_id_changed:
                conn.execute(
                    """
                    UPDATE users
                    SET parqet_access_token_enc = '',
                        parqet_refresh_token_enc = '',
                        parqet_expires_at = 0.0
                    WHERE id = ?
                    """,
                    (user_id,),
                )

            updated_row = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return self._row_to_user(updated_row)

    def update_user_password(
        self, user_id: int, current_password: str, new_password: str
    ) -> None:
        self._ensure_ready()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if not row or not verify_password(current_password, str(row["password_hash"])):
                raise PermissionError("Aktuelles Passwort ist falsch.")
            new_hash = hash_password(new_password)
            conn.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user_id)
            )
        finally:
            conn.close()

    # --- Per-User Parqet OAuth Tokens ---

    def set_user_parqet_tokens(
        self,
        user_id: int,
        access_token: str,
        refresh_token: str | None,
        expires_at: float,
    ) -> None:
        self._ensure_ready()
        enc_access = encrypt_secret(access_token, self.master_key) if access_token else ""
        conn = self._connect()
        try:
            if refresh_token is not None:
                enc_refresh = (
                    encrypt_secret(refresh_token, self.master_key) if refresh_token else ""
                )
                conn.execute(
                    """
                    UPDATE users
                    SET parqet_access_token_enc = ?,
                        parqet_refresh_token_enc = ?,
                        parqet_expires_at = ?
                    WHERE id = ?
                    """,
                    (enc_access, enc_refresh, expires_at, user_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE users
                    SET parqet_access_token_enc = ?,
                        parqet_expires_at = ?
                    WHERE id = ?
                    """,
                    (enc_access, expires_at, user_id),
                )
        finally:
            conn.close()

    def clear_user_parqet_tokens(self, user_id: int) -> None:
        self._ensure_ready()
        conn = self._connect()
        try:
            conn.execute(
                """
                UPDATE users
                SET parqet_access_token_enc = '',
                    parqet_refresh_token_enc = '',
                    parqet_expires_at = 0.0
                WHERE id = ?
                """,
                (user_id,),
            )
        finally:
            conn.close()

    # --- OIDC Account Matching & Subject Binding ---

    def match_and_bind_oidc_user(
        self, subject: str, email: str = "", preferred_username: str = ""
    ) -> dict[str, Any] | None:
        """
        Finds a user who opted into `oidc_enabled = 1`:
        1. Matches exact `oidc_subject` if previously bound.
        2. Otherwise matches unbound user (`oidc_subject = ''`) by verified `email` or `preferred_username`
           and binds `oidc_subject` on first login.
        """
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE oidc_enabled = 1 AND oidc_subject = ?",
                (subject,),
            ).fetchone()
            if row:
                return self._row_to_user(row)

            clean_email = email.strip().lower()
            if clean_email:
                row = conn.execute(
                    "SELECT * FROM users WHERE oidc_enabled = 1 AND oidc_subject = '' AND lower(email) = ?",
                    (clean_email,),
                ).fetchone()

            if not row and preferred_username.strip():
                row = conn.execute(
                    "SELECT * FROM users WHERE oidc_enabled = 1 AND oidc_subject = '' AND username = ?",
                    (preferred_username.strip(),),
                ).fetchone()

            if not row:
                return None

            user_id = int(row["id"])
            conn.execute(
                "UPDATE users SET oidc_subject = ? WHERE id = ?", (subject, user_id)
            )
            updated = conn.execute(
                "SELECT * FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            return self._row_to_user(updated)

    # --- Browser Sessions ---

    def create_session(
        self,
        user_id: int,
        token_hash: str,
        ttl_seconds: int,
        ip_address: str = "",
        user_agent: str = "",
    ) -> None:
        self._ensure_ready()
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            conn.execute(
                """
                INSERT INTO sessions (
                    token_hash, user_id, expires_at, created_at, last_seen_at, ip_address, user_agent
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    token_hash,
                    user_id,
                    now + ttl_seconds,
                    now,
                    now,
                    ip_address.strip()[:64],
                    user_agent.strip()[:180],
                ),
            )
        finally:
            conn.close()

    def get_user_by_session_hash(self, token_hash: str) -> dict[str, Any] | None:
        self._ensure_ready()
        now = time.time()
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT u.*
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
            if row:
                conn.execute(
                    "UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?",
                    (now, token_hash),
                )
                return self._row_to_user(row)
            return None
        finally:
            conn.close()

    def list_user_sessions(
        self, user_id: int, current_token_hash: str = ""
    ) -> list[dict[str, Any]]:
        self._ensure_ready()
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
            rows = conn.execute(
                """
                SELECT token_hash, expires_at, created_at, last_seen_at, ip_address, user_agent
                FROM sessions
                WHERE user_id = ?
                ORDER BY last_seen_at DESC, created_at DESC
                """,
                (user_id,),
            ).fetchall()
            return [
                {
                    "session_ref": str(r["token_hash"])[:16],
                    "ip_address": str(r["ip_address"] or "unbekannt"),
                    "user_agent": str(r["user_agent"] or ""),
                    "created_at": float(r["created_at"]),
                    "last_seen_at": float(r["last_seen_at"] or r["created_at"]),
                    "expires_at": float(r["expires_at"]),
                    "is_current": bool(
                        current_token_hash
                        and str(r["token_hash"]) == current_token_hash
                    ),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def revoke_other_sessions(self, user_id: int, keep_token_hash: str) -> int:
        self._ensure_ready()
        conn = self._connect()
        try:
            cur = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                (user_id, keep_token_hash),
            )
            return int(cur.rowcount)
        finally:
            conn.close()

    def revoke_session_by_ref(self, user_id: int, session_ref: str) -> bool:
        self._ensure_ready()
        conn = self._connect()
        try:
            cur = conn.execute(
                "DELETE FROM sessions WHERE user_id = ? AND substr(token_hash, 1, 16) = ?",
                (user_id, session_ref),
            )
            return cur.rowcount > 0
        finally:
            conn.close()

    def delete_session(self, token_hash: str) -> None:
        self._ensure_ready()
        conn = self._connect()
        try:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        finally:
            conn.close()

    # --- WebAuthn Passkeys ---

    def add_passkey(
        self,
        *,
        user_id: int,
        credential_id: str,
        name: str,
        public_key: dict[str, Any],
        sign_count: int,
    ) -> dict[str, Any]:
        self._ensure_ready()
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                INSERT INTO passkeys (user_id, credential_id, name, public_key_json, sign_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    credential_id,
                    name.strip() or "Passkey",
                    json.dumps(public_key),
                    sign_count,
                    now,
                ),
            )
            pk_id = int(cur.lastrowid)
            return {
                "id": pk_id,
                "name": name.strip() or "Passkey",
                "credential_id": credential_id,
                "created_at": now,
                "last_used_at": 0.0,
            }
        finally:
            conn.close()

    def list_user_passkeys(self, user_id: int) -> list[dict[str, Any]]:
        self._ensure_ready()
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT id, credential_id, name, sign_count, created_at, last_used_at FROM passkeys WHERE user_id = ? ORDER BY id DESC",
                (user_id,),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "credential_id": str(r["credential_id"]),
                    "name": str(r["name"]),
                    "sign_count": int(r["sign_count"]),
                    "created_at": float(r["created_at"]),
                    "last_used_at": float(r["last_used_at"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def get_passkey_by_credential_id(self, credential_id: str) -> dict[str, Any] | None:
        self._ensure_ready()
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM passkeys WHERE credential_id = ?", (credential_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "id": int(row["id"]),
                "user_id": int(row["user_id"]),
                "credential_id": str(row["credential_id"]),
                "name": str(row["name"]),
                "public_key": json.loads(str(row["public_key_json"])),
                "sign_count": int(row["sign_count"]),
            }
        finally:
            conn.close()

    def update_passkey_usage(self, passkey_id: int, new_sign_count: int) -> None:
        self._ensure_ready()
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?",
                (new_sign_count, time.time(), passkey_id),
            )
        finally:
            conn.close()

    def delete_passkey(self, user_id: int, passkey_id: int) -> bool:
        self._ensure_ready()
        conn = self._connect()
        try:
            cur = conn.execute(
                "DELETE FROM passkeys WHERE id = ? AND user_id = ?",
                (passkey_id, user_id),
            )
            return cur.rowcount > 0
        finally:
            conn.close()

    # --- Global System & OIDC Settings ---

    def get_system_settings(self, include_secret: bool = False) -> dict[str, Any]:
        self._ensure_ready()
        conn = self._connect()
        try:
            rows = conn.execute("SELECT key, value FROM system_settings").fetchall()
        finally:
            conn.close()
        kv = {str(r["key"]): str(r["value"]) for r in rows}
        secret_plain = self._decrypt_safe(kv.get("oidc_client_secret_enc", ""))
        result: dict[str, Any] = {
            "allow_registration": kv.get("allow_registration") == "true",
            "oidc_enabled": kv.get("oidc_enabled") == "true",
            "oidc_provider_name": kv.get("oidc_provider_name") or "Single Sign-On (OIDC)",
            "oidc_issuer_url": kv.get("oidc_issuer_url") or "",
            "oidc_client_id": kv.get("oidc_client_id") or "",
            "oidc_has_client_secret": bool(secret_plain),
            "oidc_scopes": kv.get("oidc_scopes") or "openid profile email",
        }
        if include_secret:
            result["oidc_client_secret"] = secret_plain
        return result

    def update_system_settings(
        self,
        *,
        allow_registration: bool | None = None,
        oidc_enabled: bool | None = None,
        oidc_provider_name: str | None = None,
        oidc_issuer_url: str | None = None,
        oidc_client_id: str | None = None,
        oidc_client_secret: str | None = None,
        oidc_scopes: str | None = None,
    ) -> dict[str, Any]:
        self._ensure_ready()
        updates: dict[str, str] = {}
        if allow_registration is not None:
            updates["allow_registration"] = "true" if allow_registration else "false"
        if oidc_enabled is not None:
            updates["oidc_enabled"] = "true" if oidc_enabled else "false"
        if oidc_provider_name is not None:
            updates["oidc_provider_name"] = (
                oidc_provider_name.strip() or "Single Sign-On (OIDC)"
            )
        if oidc_issuer_url is not None:
            updates["oidc_issuer_url"] = oidc_issuer_url.strip().rstrip("/")
        if oidc_client_id is not None:
            updates["oidc_client_id"] = oidc_client_id.strip()
        if oidc_client_secret is not None:
            clean_sec = oidc_client_secret.strip()
            updates["oidc_client_secret_enc"] = (
                encrypt_secret(clean_sec, self.master_key) if clean_sec else ""
            )
        if oidc_scopes is not None:
            updates["oidc_scopes"] = oidc_scopes.strip() or "openid profile email"

        if updates:
            with self._transaction() as conn:
                for k, v in updates.items():
                    conn.execute(
                        "INSERT OR REPLACE INTO system_settings (key, value) VALUES (?, ?)",
                        (k, v),
                    )
        return self.get_system_settings()
