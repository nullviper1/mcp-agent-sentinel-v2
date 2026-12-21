"""SQLite persistence: agents, sessions, capability tokens, nonces, history, audit log.

All SQL uses bound parameters. Raw bearer secrets are never stored, only their
SHA-256. The audit log is an append-only hash chain so tampering is detectable.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import struct
import threading
from dataclasses import dataclass
from typing import Any, Literal

from app.crypto import hash_secret, new_secret, sha256_hex
from engine.models import NonceStatus, canonical_json

Role = Literal["admin", "auditor"]
GENESIS_HASH = "0" * 64

_SCHEMA = """
CREATE TABLE IF NOT EXISTS principals (
    key_hash   TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('admin', 'auditor')),
    created_at REAL NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS agents (
    agent_id       TEXT PRIMARY KEY,
    public_key     TEXT NOT NULL,
    allowed_scopes TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at     REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL REFERENCES agents (agent_id),
    created_at REAL NOT NULL,
    revoked_at REAL
);
CREATE TABLE IF NOT EXISTS capability_tokens (
    token_hash TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES sessions (session_id),
    agent_id   TEXT NOT NULL REFERENCES agents (agent_id),
    scopes     TEXT NOT NULL,
    issued_at  REAL NOT NULL,
    expires_at REAL NOT NULL,
    revoked    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS nonces (
    nonce      TEXT PRIMARY KEY,
    agent_id   TEXT NOT NULL,
    issued_at  REAL NOT NULL,
    expires_at REAL NOT NULL,
    used_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_nonces_agent ON nonces (agent_id, used_at, expires_at);
CREATE TABLE IF NOT EXISTS call_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL REFERENCES sessions (session_id),
    tool       TEXT NOT NULL,
    ts         REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_session ON call_history (session_id);
CREATE INDEX IF NOT EXISTS idx_sessions_agent ON sessions (agent_id);
CREATE TABLE IF NOT EXISTS server_keys (
    name TEXT PRIMARY KEY,
    key  BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    outcome    TEXT NOT NULL,
    detail     TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class Principal:
    name: str
    role: Role


@dataclass(frozen=True)
class Agent:
    agent_id: str
    public_key: str
    allowed_scopes: list[str]
    status: str


@dataclass(frozen=True)
class Session:
    session_id: str
    agent_id: str
    revoked_at: float | None


@dataclass(frozen=True)
class CapabilityToken:
    session_id: str
    agent_id: str
    scopes: list[str]
    expires_at: float
    revoked: bool


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    ts: float
    actor: str
    action: str
    outcome: str
    detail: dict[str, Any]
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class ChainReport:
    valid: bool
    entries_checked: int
    first_invalid_seq: int | None


def _entry_hash(
    prev_hash: str, ts: float, actor: str, action: str, outcome: str, detail: str
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "ts": ts,
        "actor": actor,
        "action": action,
        "outcome": outcome,
        "detail": detail,
    }
    return sha256_hex(canonical_json(payload))


class Store:
    """Thread-safe wrapper around one SQLite connection (WAL mode for file databases)."""

    def __init__(self, db_path: str) -> None:
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.execute(
            "INSERT OR IGNORE INTO server_keys (name, key) VALUES ('nonce', ?)",
            (secrets.token_bytes(32),),
        )
        self._nonce_key: bytes = self._conn.execute(
            "SELECT key FROM server_keys WHERE name = 'nonce'"
        ).fetchone()["key"]

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _tx(self) -> _Transaction:
        return _Transaction(self._conn, self._lock)

    # -------------------------------------------------------------- principals

    def upsert_principal(self, name: str, role: Role, api_key: str, now: float) -> None:
        with self._tx() as cur:
            cur.execute("DELETE FROM principals WHERE name = ?", (name,))
            cur.execute(
                "INSERT INTO principals (key_hash, name, role, created_at) VALUES (?, ?, ?, ?)",
                (hash_secret(api_key), name, role, now),
            )

    def create_principal(self, name: str, role: Role, now: float) -> str:
        api_key = new_secret()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO principals (key_hash, name, role, created_at) VALUES (?, ?, ?, ?)",
                (hash_secret(api_key), name, role, now),
            )
        return api_key

    def principal_by_key(self, api_key: str) -> Principal | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT name, role FROM principals WHERE key_hash = ? AND active = 1",
                (hash_secret(api_key),),
            ).fetchone()
        return Principal(name=row["name"], role=row["role"]) if row else None

    # ------------------------------------------------------------------ agents

    def register_agent(self, agent_id: str, public_key: str, scopes: list[str], now: float) -> None:
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO agents (agent_id, public_key, allowed_scopes, status, created_at) "
                "VALUES (?, ?, ?, 'active', ?)",
                (agent_id, public_key, json.dumps(sorted(set(scopes))), now),
            )

    def get_agent(self, agent_id: str) -> Agent | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT agent_id, public_key, allowed_scopes, status FROM agents "
                "WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
        if row is None:
            return None
        return Agent(
            agent_id=row["agent_id"],
            public_key=row["public_key"],
            allowed_scopes=json.loads(row["allowed_scopes"]),
            status=row["status"],
        )

    def revoke_agent(self, agent_id: str, now: float) -> bool:
        with self._tx() as cur:
            cur.execute(
                "UPDATE agents SET status = 'revoked' WHERE agent_id = ? AND status = 'active'",
                (agent_id,),
            )
            changed = cur.rowcount == 1
            cur.execute(
                "UPDATE sessions SET revoked_at = ? WHERE agent_id = ? AND revoked_at IS NULL",
                (now, agent_id),
            )
            cur.execute("UPDATE capability_tokens SET revoked = 1 WHERE agent_id = ?", (agent_id,))
        return changed

    # ---------------------------------------------------------------- sessions

    def create_session(self, agent_id: str, now: float) -> str:
        session_id = new_secret()
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO sessions (session_id, agent_id, created_at) VALUES (?, ?, ?)",
                (session_id, agent_id, now),
            )
        return session_id

    def get_session(self, session_id: str) -> Session | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT session_id, agent_id, revoked_at FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return Session(
            session_id=row["session_id"], agent_id=row["agent_id"], revoked_at=row["revoked_at"]
        )

    def revoke_session(self, session_id: str, now: float) -> bool:
        with self._tx() as cur:
            cur.execute(
                "UPDATE sessions SET revoked_at = ? WHERE session_id = ? AND revoked_at IS NULL",
                (now, session_id),
            )
            changed = cur.rowcount == 1
            cur.execute(
                "UPDATE capability_tokens SET revoked = 1 WHERE session_id = ?", (session_id,)
            )
        return changed

    # -------------------------------------------------------------- capabilities

    def issue_token(
        self, session_id: str, agent_id: str, scopes: list[str], now: float, ttl: int
    ) -> tuple[str, float]:
        token = new_secret()
        expires_at = now + ttl
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO capability_tokens "
                "(token_hash, session_id, agent_id, scopes, issued_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    hash_secret(token),
                    session_id,
                    agent_id,
                    json.dumps(sorted(set(scopes))),
                    now,
                    expires_at,
                ),
            )
        return token, expires_at

    def get_token(self, token: str) -> CapabilityToken | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT session_id, agent_id, scopes, expires_at, revoked "
                "FROM capability_tokens WHERE token_hash = ?",
                (hash_secret(token),),
            ).fetchone()
        if row is None:
            return None
        return CapabilityToken(
            session_id=row["session_id"],
            agent_id=row["agent_id"],
            scopes=json.loads(row["scopes"]),
            expires_at=row["expires_at"],
            revoked=bool(row["revoked"]),
        )

    # ------------------------------------------------------------------ nonces

    def _nonce_mac(self, agent_id: str, body: bytes) -> bytes:
        return hmac.new(
            self._nonce_key, agent_id.encode() + b"\x00" + body, hashlib.sha256
        ).digest()

    def issue_nonce(self, agent_id: str, now: float, ttl: int) -> tuple[str, float]:
        """Issue a short-lived nonce bound to ``agent_id``.

        Nothing is stored: the nonce carries its expiry under a server MAC. Issuing
        is unauthenticated, so there must be no per-agent quota for a stranger to fill.
        """
        expires_at = now + ttl
        body = secrets.token_bytes(16) + struct.pack(">d", expires_at)
        nonce = base64.urlsafe_b64encode(body + self._nonce_mac(agent_id, body))
        return nonce.decode().rstrip("="), expires_at

    def consume_nonce(self, agent_id: str, nonce: str, now: float) -> NonceStatus:
        """Atomically mark a nonce used. Exactly one caller can ever see ``fresh``."""
        try:
            raw = base64.urlsafe_b64decode(nonce + "=" * (-len(nonce) % 4))
        except ValueError:
            return "unknown"
        body, mac = raw[:24], raw[24:]
        if len(body) != 24 or not hmac.compare_digest(mac, self._nonce_mac(agent_id, body)):
            return "unknown"
        expires_at = struct.unpack(">d", body[16:])[0]
        if expires_at <= now:
            return "expired"
        # Keyed on the MAC-covered bytes, so re-encoding a used nonce cannot revive it.
        key = sha256_hex(body)
        with self._tx() as cur:
            cur.execute("DELETE FROM nonces WHERE expires_at <= ?", (now - 3600,))
            cur.execute(
                "INSERT OR IGNORE INTO nonces (nonce, agent_id, issued_at, expires_at, used_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (key, agent_id, now, expires_at, now),
            )
            return "fresh" if cur.rowcount == 1 else "replayed"

    # ----------------------------------------------------------------- history

    def record_call(self, session_id: str, tool: str, now: float) -> None:
        with self._tx() as cur:
            cur.execute(
                "INSERT INTO call_history (session_id, tool, ts) VALUES (?, ?, ?)",
                (session_id, tool, now),
            )

    def agent_history(self, agent_id: str, since: float) -> list[tuple[str, float]]:
        """Allowed calls by this agent across *all* its sessions, oldest first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT h.tool, h.ts FROM call_history AS h "
                "JOIN sessions AS s ON s.session_id = h.session_id "
                "WHERE s.agent_id = ? AND h.ts > ? ORDER BY h.id",
                (agent_id, since),
            ).fetchall()
        return [(row["tool"], row["ts"]) for row in rows]

    # ------------------------------------------------------------------- audit

    def audit(
        self, *, actor: str, action: str, outcome: str, detail: dict[str, Any], now: float
    ) -> int:
        detail_json = canonical_json(detail).decode()
        with self._tx() as cur:
            last = cur.execute(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = last["entry_hash"] if last else GENESIS_HASH
            entry_hash = _entry_hash(prev_hash, now, actor, action, outcome, detail_json)
            cur.execute(
                "INSERT INTO audit_log (ts, actor, action, outcome, detail, prev_hash, entry_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now, actor, action, outcome, detail_json, prev_hash, entry_hash),
            )
            seq = cur.lastrowid
        if seq is None:  # pragma: no cover - sqlite always sets lastrowid on INSERT
            raise RuntimeError("audit insert returned no row id")
        return seq

    def audit_entries(self, limit: int, action: str | None = None) -> list[AuditRecord]:
        query = "SELECT * FROM audit_log"
        params: tuple[Any, ...] = ()
        if action is not None:
            query += " WHERE action = ?"
            params = (action,)
        query += " ORDER BY seq DESC LIMIT ?"
        with self._lock:
            rows = self._conn.execute(query, (*params, limit)).fetchall()
        return [
            AuditRecord(
                seq=row["seq"],
                ts=row["ts"],
                actor=row["actor"],
                action=row["action"],
                outcome=row["outcome"],
                detail=json.loads(row["detail"]),
                prev_hash=row["prev_hash"],
                entry_hash=row["entry_hash"],
            )
            for row in rows
        ]

    def verify_audit_chain(self) -> ChainReport:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_log ORDER BY seq").fetchall()
        prev = GENESIS_HASH
        for row in rows:
            expected = _entry_hash(
                prev, row["ts"], row["actor"], row["action"], row["outcome"], row["detail"]
            )
            if row["prev_hash"] != prev or row["entry_hash"] != expected:
                return ChainReport(
                    valid=False, entries_checked=len(rows), first_invalid_seq=row["seq"]
                )
            prev = row["entry_hash"]
        return ChainReport(valid=True, entries_checked=len(rows), first_invalid_seq=None)


class _Transaction:
    """``BEGIN IMMEDIATE`` ... ``COMMIT``/``ROLLBACK`` under the store lock."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock) -> None:
        self._conn = conn
        self._lock = lock

    def __enter__(self) -> sqlite3.Cursor:
        self._lock.acquire()
        try:
            self._conn.execute("BEGIN IMMEDIATE")
        except BaseException:
            self._lock.release()
            raise
        return self._conn.cursor()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        try:
            self._conn.execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            self._lock.release()
