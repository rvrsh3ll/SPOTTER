"""Shared user/session store for SPOTTER authentication.

This module is the single source of truth for the auth database: schema, password
hashing, user CRUD and session lifecycle. It is imported by BOTH:

  * auth-api/app.py            — inside the spotter-auth container (same directory)
  * scripts/spotter_user.py    — on the host, via a sys.path insert

so the hashing parameters can never drift between the service that verifies a
password and the CLI that sets it.

Accounts are not self-activating. The first administrator is created once, by
the setup wizard or by `spotter_user.py add --admin`. Later registrations land
as pending and cannot sign in until an administrator approves them. setup_complete
is sticky: deleting every account does not reopen the wizard.

Stdlib only, by design. The host CLI must run with no virtualenv and no pip
install, and the container image should not need a crypto dependency for this.

The database is a SQLite file (default /data/auth.db, bind-mounted from
deployment/auth-data/) holding four tables:

  users                 — one row per operator; carries the lockout counters
  sessions              — one row per live login; only the SHA-256 of the cookie is stored,
                          so a stolen database cannot be replayed as a session cookie
  operator_llm_keys     — one sealed Open WebUI token per operator
  operator_transcripts  — one sealed Prompt-tab transcript per operator and campaign

The token and the transcripts are sealed with a key that is NOT in this file.
SPOTTER_OPERATOR_STATE_KEY lives in the machine secret tier. A copy of auth.db
without that key does not yield either value. The construction is HMAC-SHA256
in counter mode, then HMAC-SHA256 over the ciphertext (encrypt-then-MAC). The
two keys are domain-separated from the env value. Each value gets its own
random 16-byte nonce. This stays in the stdlib so the host CLI can import this
module without an extra package.

Password format is self-describing so the cost parameters can be raised later
without invalidating existing rows:

    scrypt$<n>$<r>$<p>$<salt_b64>$<hash_b64>
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

# ── Password hashing parameters ──────────────────────────────────────────────
# Change these and existing hashes keep working: verify_password() reads the
# parameters back out of each stored string. Only newly-set passwords use the
# new values.
#
# maxmem must exceed 128 * N * r bytes (32 MiB at N=2**15, r=8); OpenSSL's
# default cap is exactly 32 MiB, which this would trip, so it is set explicitly.
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
SCRYPT_MAXMEM = 64 * 1024 * 1024
SALT_BYTES = 16

# ── Session / lockout tuning (env-overridable) ───────────────────────────────
DEFAULT_DB_PATH = "/data/auth.db"
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MIN_PASSWORD_LEN = 8

APPROVED = "approved"
PENDING = "pending"
REJECTED = "rejected"


class LastAdminError(Exception):
    """Refusing an operation that would leave the install with no active admin."""


class SetupClosed(Exception):
    """The one-time administrator wizard has already been used, or a user exists."""


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name) or default)
    except (TypeError, ValueError):
        return default


def session_idle_seconds() -> float:
    return _env_float("SPOTTER_SESSION_IDLE_HOURS", 12.0) * 3600.0


def session_max_seconds() -> float:
    return _env_float("SPOTTER_SESSION_MAX_DAYS", 7.0) * 86400.0


def login_max_fails() -> int:
    return _env_int("SPOTTER_LOGIN_MAX_FAILS", 10)


def login_lock_seconds() -> float:
    return _env_float("SPOTTER_LOGIN_LOCK_MINUTES", 15.0) * 60.0


def db_path() -> str:
    return (os.environ.get("SPOTTER_AUTH_DB") or DEFAULT_DB_PATH).strip()


# ── Connection / schema ──────────────────────────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username     TEXT    PRIMARY KEY,
    password     TEXT    NOT NULL,
    is_admin     INTEGER NOT NULL DEFAULT 0,
    is_active    INTEGER NOT NULL DEFAULT 1,
    created_at   REAL    NOT NULL,
    failed_count INTEGER NOT NULL DEFAULT 0,
    locked_until REAL    NOT NULL DEFAULT 0,
    approval_status TEXT NOT NULL DEFAULT 'approved',
    requested_at REAL    NOT NULL DEFAULT 0,
    approved_by  TEXT    NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS auth_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_sha256 TEXT PRIMARY KEY,
    username     TEXT NOT NULL,
    created_at   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    expires_at   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_username ON sessions(username);
CREATE INDEX IF NOT EXISTS idx_sessions_expires  ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS operator_llm_keys (
    username   TEXT PRIMARY KEY,
    ciphertext BLOB NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS operator_transcripts (
    username    TEXT NOT NULL,
    campaign_id TEXT NOT NULL,
    ciphertext  BLOB NOT NULL,
    updated_at  REAL NOT NULL,
    PRIMARY KEY (username, campaign_id)
);
"""


def connect(path: Optional[str] = None) -> sqlite3.Connection:
    """Open (and initialise) the auth database.

    WAL mode is used because the container and the host CLI may hold the file
    open at the same time; the busy timeout covers the brief write overlap.
    """
    target = path or db_path()
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(target, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(_SCHEMA)
    _migrate(conn)
    conn.commit()
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Add columns and the setup flag without disturbing an existing install.

    A database that already has operators is treated as set up, so pulling this
    change does not turn the login page into a wizard on a live host. A database
    with no users leaves the wizard open.
    """
    cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
    for name, decl in (
        ("approval_status", "TEXT NOT NULL DEFAULT 'approved'"),
        ("requested_at", "REAL NOT NULL DEFAULT 0"),
        ("approved_by", "TEXT NOT NULL DEFAULT ''"),
    ):
        if name not in cols:
            conn.execute(f"ALTER TABLE users ADD COLUMN {name} {decl}")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS auth_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
    )
    row = conn.execute(
        "SELECT value FROM auth_meta WHERE key = 'setup_complete'"
    ).fetchone()
    if row is None:
        n = conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
        conn.execute(
            "INSERT INTO auth_meta (key, value) VALUES ('setup_complete', ?)",
            ("1" if n else "0",),
        )


# ── Password hashing ─────────────────────────────────────────────────────────

def hash_password(password: str) -> str:
    """Return a self-describing scrypt hash string for `password`."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
    salt = secrets.token_bytes(SALT_BYTES)
    dk = hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_DKLEN, maxmem=SCRYPT_MAXMEM,
    )
    return "scrypt${}${}${}${}${}".format(
        SCRYPT_N, SCRYPT_R, SCRYPT_P,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    """Constant-time check of `password` against a stored hash string."""
    if not password or not encoded:
        return False
    try:
        scheme, n_s, r_s, p_s, salt_b64, hash_b64 = encoded.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        dk = hashlib.scrypt(
            password.encode("utf-8"), salt=salt,
            n=int(n_s), r=int(r_s), p=int(p_s), dklen=len(expected), maxmem=SCRYPT_MAXMEM,
        )
    except (ValueError, TypeError, MemoryError):
        return False
    return hmac.compare_digest(dk, expected)


def normalise_username(username: str) -> str:
    """Lowercase and validate a username. Raises ValueError if malformed."""
    name = (username or "").strip().lower()
    if not USERNAME_RE.match(name):
        raise ValueError(
            "username must be 1-32 chars of a-z, 0-9, dot, underscore or hyphen, "
            "and start with a letter or digit"
        )
    return name


# ── User CRUD ────────────────────────────────────────────────────────────────

def add_user(conn: sqlite3.Connection, username: str, password: str,
             is_admin: bool = False) -> str:
    """Create an already-approved account. Used by the CLI and the admin portal.

    A pending registration does not come through here — that path cannot set
    is_admin. Creating an administrator also closes the one-time setup wizard.
    """
    name = normalise_username(username)
    conn.execute(
        "INSERT INTO users (username, password, is_admin, is_active, created_at, "
        "approval_status, requested_at, approved_by) "
        "VALUES (?, ?, ?, 1, ?, ?, 0, '')",
        (name, hash_password(password), 1 if is_admin else 0, time.time(), APPROVED),
    )
    if is_admin:
        _mark_setup_complete(conn)
    conn.commit()
    return name


def set_password(conn: sqlite3.Connection, username: str, password: str) -> None:
    name = normalise_username(username)
    cur = conn.execute(
        "UPDATE users SET password = ?, failed_count = 0, locked_until = 0 WHERE username = ?",
        (hash_password(password), name),
    )
    if cur.rowcount == 0:
        raise KeyError(name)
    conn.commit()


def set_active(conn: sqlite3.Connection, username: str, active: bool) -> None:
    name = normalise_username(username)
    row = get_user(conn, name)
    if row is None:
        raise KeyError(name)
    if active and row["approval_status"] != APPROVED:
        raise ValueError("account is not approved")
    if not active:
        _refuse_last_admin(conn, name)
    conn.execute(
        "UPDATE users SET is_active = ? WHERE username = ?", (1 if active else 0, name)
    )
    if not active:
        # Disabling must terminate live sessions, not just block future logins.
        conn.execute("DELETE FROM sessions WHERE username = ?", (name,))
    conn.commit()


def delete_user(conn: sqlite3.Connection, username: str) -> None:
    name = normalise_username(username)
    if get_user(conn, name) is None:
        raise KeyError(name)
    _refuse_last_admin(conn, name)
    cur = conn.execute("DELETE FROM users WHERE username = ?", (name,))
    if cur.rowcount == 0:
        raise KeyError(name)
    conn.execute("DELETE FROM sessions WHERE username = ?", (name,))
    conn.execute("DELETE FROM operator_llm_keys WHERE username = ?", (name,))
    conn.execute("DELETE FROM operator_transcripts WHERE username = ?", (name,))
    conn.commit()


def get_user(conn: sqlite3.Connection, username: str) -> Optional[sqlite3.Row]:
    try:
        name = normalise_username(username)
    except ValueError:
        return None
    cur = conn.execute("SELECT * FROM users WHERE username = ?", (name,))
    return cur.fetchone()


def list_users(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    cur = conn.execute(
        "SELECT username, is_admin, is_active, created_at, failed_count, locked_until, "
        "approval_status, requested_at, approved_by "
        "FROM users ORDER BY username"
    )
    return [dict(r) for r in cur.fetchall()]


def list_usernames(conn: sqlite3.Connection, active_only: bool = True) -> List[str]:
    sql = "SELECT username FROM users"
    if active_only:
        # Pending and rejected rows are inactive, but keep the approval check so
        # a half-migrated row cannot appear in the campaign share picker.
        sql += " WHERE is_active = 1 AND approval_status = 'approved'"
    sql += " ORDER BY username"
    return [r["username"] for r in conn.execute(sql).fetchall()]


def user_count(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"])


def active_admin_count(conn: sqlite3.Connection) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM users "
        "WHERE is_admin = 1 AND is_active = 1 AND approval_status = ?",
        (APPROVED,),
    ).fetchone()
    return int(row["n"])


def setup_complete(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT value FROM auth_meta WHERE key = 'setup_complete'"
    ).fetchone()
    return bool(row and row["value"] == "1")


def _mark_setup_complete(conn: sqlite3.Connection) -> None:
    conn.execute(
        "INSERT INTO auth_meta (key, value) VALUES ('setup_complete', '1') "
        "ON CONFLICT(key) DO UPDATE SET value = '1'"
    )


def mark_setup_complete(conn: sqlite3.Connection) -> None:
    _mark_setup_complete(conn)
    conn.commit()


def _is_active_admin(row: sqlite3.Row) -> bool:
    return (
        bool(row["is_admin"])
        and bool(row["is_active"])
        and row["approval_status"] == APPROVED
    )


def _refuse_last_admin(conn: sqlite3.Connection, username: str) -> None:
    row = get_user(conn, username)
    if row is None or not _is_active_admin(row):
        return
    if active_admin_count(conn) <= 1:
        raise LastAdminError("cannot remove the last active administrator")


def public_user(row: Dict[str, Any]) -> Dict[str, Any]:
    """Account fields safe to return to an administrator. Never includes a hash."""
    now = time.time()
    status = row.get("approval_status") or APPROVED
    if row.get("locked_until") and row["locked_until"] > now:
        state = "locked"
    elif status == PENDING:
        state = "pending"
    elif status == REJECTED:
        state = "rejected"
    elif not row.get("is_active"):
        state = "disabled"
    else:
        state = "active"
    return {
        "username": row["username"],
        "is_admin": bool(row["is_admin"]),
        "is_active": bool(row["is_active"]),
        "approval_status": status,
        "state": state,
        "created_at": row.get("created_at") or 0,
        "approved_by": row.get("approved_by") or "",
    }


def set_admin(conn: sqlite3.Connection, username: str, is_admin: bool) -> None:
    name = normalise_username(username)
    row = get_user(conn, name)
    if row is None:
        raise KeyError(name)
    if is_admin and row["approval_status"] != APPROVED:
        raise ValueError("only an approved account can be an administrator")
    if not is_admin:
        _refuse_last_admin(conn, name)
    conn.execute(
        "UPDATE users SET is_admin = ? WHERE username = ?",
        (1 if is_admin else 0, name),
    )
    if is_admin:
        _mark_setup_complete(conn)
    conn.commit()


def approve_user(conn: sqlite3.Connection, username: str, approver: str) -> None:
    name = normalise_username(username)
    row = get_user(conn, name)
    if row is None:
        raise KeyError(name)
    if row["approval_status"] == REJECTED:
        raise ValueError("rejected accounts must be deleted before they can register again")
    approver_name = normalise_username(approver)
    conn.execute(
        "UPDATE users SET approval_status = ?, is_active = 1, approved_by = ? "
        "WHERE username = ?",
        (APPROVED, approver_name, name),
    )
    conn.commit()


def reject_user(conn: sqlite3.Connection, username: str, approver: str) -> None:
    name = normalise_username(username)
    row = get_user(conn, name)
    if row is None:
        raise KeyError(name)
    _refuse_last_admin(conn, name)
    approver_name = normalise_username(approver)
    conn.execute(
        "UPDATE users SET approval_status = ?, is_active = 0, is_admin = 0, "
        "approved_by = ? WHERE username = ?",
        (REJECTED, approver_name, name),
    )
    conn.execute("DELETE FROM sessions WHERE username = ?", (name,))
    conn.commit()


def _burn_password_check() -> None:
    """Spend a scrypt so a rejected registration is not a fast path."""
    hashlib.scrypt(
        b"absent", salt=b"0" * SALT_BYTES, n=SCRYPT_N, r=SCRYPT_R,
        p=SCRYPT_P, dklen=SCRYPT_DKLEN, maxmem=SCRYPT_MAXMEM,
    )


def request_account(conn: sqlite3.Connection, username: str, password: str) -> str:
    """Record a pending, non-admin account.

    Returns 'created', 'exists', or 'invalid'. Callers must not reflect that
    distinction to the client. An existing username is left untouched, including
    its password — a second registration must not be an account takeover.
    """
    try:
        name = normalise_username(username)
    except ValueError:
        _burn_password_check()
        return "invalid"
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        _burn_password_check()
        return "invalid"
    if get_user(conn, name) is not None:
        hash_password(password)
        return "exists"
    now = time.time()
    conn.execute(
        "INSERT INTO users (username, password, is_admin, is_active, created_at, "
        "approval_status, requested_at, approved_by) "
        "VALUES (?, ?, 0, 0, ?, ?, ?, '')",
        (name, hash_password(password), now, PENDING, now),
    )
    conn.commit()
    return "created"


def claim_setup(conn: sqlite3.Connection, username: str, password: str) -> str:
    """Create the first administrator exactly once.

    Holds a write lock across the emptiness check and the insert, so two
    simultaneous wizard submissions cannot both succeed.
    """
    name = normalise_username(username)
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"password must be at least {MIN_PASSWORD_LEN} characters")
    password_hash = hash_password(password)
    conn.execute("BEGIN IMMEDIATE")
    try:
        if setup_complete(conn) or user_count(conn) > 0:
            conn.rollback()
            raise SetupClosed("administrator setup is closed")
        now = time.time()
        conn.execute(
            "INSERT INTO users (username, password, is_admin, is_active, created_at, "
            "approval_status, requested_at, approved_by) "
            "VALUES (?, ?, 1, 1, ?, ?, 0, '')",
            (name, password_hash, now, APPROVED),
        )
        _mark_setup_complete(conn)
        conn.commit()
    except SetupClosed:
        raise
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise SetupClosed("administrator setup is closed") from exc
    except Exception:
        conn.rollback()
        raise
    return name


# ── Authentication ───────────────────────────────────────────────────────────

def authenticate(conn: sqlite3.Connection, username: str,
                 password: str) -> Tuple[bool, str]:
    """Verify credentials, applying and maintaining the lockout counters.

    Returns (ok, reason). `reason` is for logging only — callers must return a
    single generic message to the client so the endpoint cannot be used to
    enumerate usernames or discover which accounts are locked.
    """
    row = get_user(conn, username)
    now = time.time()

    if row is None:
        # Spend comparable time on unknown users so response latency does not
        # reveal whether the account exists.
        hashlib.scrypt(b"absent", salt=b"0" * SALT_BYTES, n=SCRYPT_N, r=SCRYPT_R,
                       p=SCRYPT_P, dklen=SCRYPT_DKLEN, maxmem=SCRYPT_MAXMEM)
        return False, "no such user"

    if not row["is_active"] or row["approval_status"] != APPROVED:
        return False, "account disabled"

    if row["locked_until"] and row["locked_until"] > now:
        return False, "account locked"

    if not verify_password(password, row["password"]):
        fails = int(row["failed_count"]) + 1
        locked_until = now + login_lock_seconds() if fails >= login_max_fails() else 0.0
        conn.execute(
            "UPDATE users SET failed_count = ?, locked_until = ? WHERE username = ?",
            (fails, locked_until, row["username"]),
        )
        conn.commit()
        return False, "bad password"

    if row["failed_count"] or row["locked_until"]:
        conn.execute(
            "UPDATE users SET failed_count = 0, locked_until = 0 WHERE username = ?",
            (row["username"],),
        )
        conn.commit()
    return True, "ok"


# ── Sessions ─────────────────────────────────────────────────────────────────

def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(conn: sqlite3.Connection, username: str) -> str:
    """Mint a session and return the raw token (only its hash is persisted)."""
    name = normalise_username(username)
    token = secrets.token_urlsafe(32)
    now = time.time()
    conn.execute(
        "INSERT INTO sessions (token_sha256, username, created_at, last_seen, expires_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (_token_hash(token), name, now, now, now + session_max_seconds()),
    )
    conn.commit()
    return token


def validate_session_row(conn: sqlite3.Connection, token: str) -> Optional[Dict[str, Any]]:
    """Return {username, is_admin} for a live session, sliding its idle window.

    Enforces both the absolute lifetime (expires_at, fixed at login) and the
    idle timeout (last_seen). Also re-checks that the account is still active,
    so disabling a user takes effect on their next request.

    `is_admin` rides along on the join that already had to happen for
    `is_active`, so resolving the role costs no extra query — which matters
    because /auth/verify runs on every single proxied request.
    """
    if not token:
        return None
    now = time.time()
    cur = conn.execute(
        "SELECT s.username, s.last_seen, s.expires_at, u.is_active, u.is_admin "
        "FROM sessions s LEFT JOIN users u ON u.username = s.username "
        "WHERE s.token_sha256 = ?",
        (_token_hash(token),),
    )
    row = cur.fetchone()
    if row is None:
        return None

    expired = now > row["expires_at"] or (now - row["last_seen"]) > session_idle_seconds()
    if expired or not row["is_active"]:
        conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (_token_hash(token),))
        conn.commit()
        return None

    # Only write when the timestamp has moved meaningfully — /auth/verify runs on
    # every proxied request, and a write per request would serialise the whole UI.
    if now - row["last_seen"] > 60:
        conn.execute(
            "UPDATE sessions SET last_seen = ? WHERE token_sha256 = ?",
            (now, _token_hash(token)),
        )
        conn.commit()
    return {"username": row["username"], "is_admin": bool(row["is_admin"])}


def validate_session(conn: sqlite3.Connection, token: str) -> Optional[str]:
    """Username for a live session, or None. Thin wrapper over the row form."""
    row = validate_session_row(conn, token)
    return row["username"] if row else None


def delete_session(conn: sqlite3.Connection, token: str) -> None:
    if not token:
        return
    conn.execute("DELETE FROM sessions WHERE token_sha256 = ?", (_token_hash(token),))
    conn.commit()


def delete_sessions_for(conn: sqlite3.Connection, username: str) -> int:
    name = normalise_username(username)
    cur = conn.execute("DELETE FROM sessions WHERE username = ?", (name,))
    conn.commit()
    return cur.rowcount


def delete_all_sessions(conn: sqlite3.Connection) -> int:
    cur = conn.execute("DELETE FROM sessions")
    conn.commit()
    return cur.rowcount


def list_sessions(conn: sqlite3.Connection) -> List[Dict[str, Any]]:
    cur = conn.execute(
        "SELECT username, created_at, last_seen, expires_at FROM sessions "
        "ORDER BY username, created_at"
    )
    return [dict(r) for r in cur.fetchall()]


def purge_expired(conn: sqlite3.Connection) -> int:
    now = time.time()
    cur = conn.execute(
        "DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?",
        (now, now - session_idle_seconds()),
    )
    conn.commit()
    return cur.rowcount


# ── Per-operator LLM token and Prompt-tab transcript ─────────────────────────
# Sealed at rest. The wrapping key is SPOTTER_OPERATOR_STATE_KEY and is never
# written into this database. Rows are readable only by the code that already
# knows which operator the session resolved to; nothing here lists every token.

STATE_KEY_ENV = "SPOTTER_OPERATOR_STATE_KEY"
LLM_KEY_MAX = 4096
TRANSCRIPT_MAX_BYTES = 1_500_000
_CAMP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_NONE_CAMPAIGN = "_none"
_SEAL_MAGIC = b"os1"
_NONCE_LEN = 16
_TAG_LEN = 32
_HIST_ROLES = frozenset({"user", "assistant", "system", "tool"})
_LOG_ROLES = frozenset({"user", "assistant", "error", "tool"})


class StateKeyMissing(Exception):
    """SPOTTER_OPERATOR_STATE_KEY is unset or too short. Refuse to store plaintext."""


class StateCorrupt(Exception):
    """A sealed value failed authentication. Do not overwrite it with empty."""


class StateTooLarge(Exception):
    """The transcript does not fit the per-campaign cap."""


def state_configured() -> bool:
    try:
        _state_keys()
    except StateKeyMissing:
        return False
    return True


def _state_keys() -> Tuple[bytes, bytes]:
    raw = (os.environ.get(STATE_KEY_ENV) or "").strip()
    if len(raw) < 32:
        raise StateKeyMissing(
            f"{STATE_KEY_ENV} must be at least 32 characters"
        )
    master = raw.encode("utf-8")
    enc = hmac.new(master, b"spotter-operator-state-enc-v1", hashlib.sha256).digest()
    mac = hmac.new(master, b"spotter-operator-state-mac-v1", hashlib.sha256).digest()
    return enc, mac


def _xor_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = hmac.new(
            key, b"stream" + nonce + counter.to_bytes(8, "big"), hashlib.sha256
        ).digest()
        take = min(len(block), len(data) - offset)
        for i in range(take):
            out[offset + i] = data[offset + i] ^ block[i]
        offset += take
        counter += 1
    return bytes(out)


def seal(plaintext: bytes) -> bytes:
    """Encrypt-then-MAC. A fresh nonce is stored with the ciphertext."""
    enc_key, mac_key = _state_keys()
    nonce = secrets.token_bytes(_NONCE_LEN)
    ct = _xor_stream(enc_key, nonce, plaintext)
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return _SEAL_MAGIC + nonce + tag + ct


def open_sealed(blob: bytes) -> bytes:
    """Return the plaintext, or raise StateCorrupt / StateKeyMissing."""
    enc_key, mac_key = _state_keys()
    if not isinstance(blob, (bytes, bytearray)):
        raise StateCorrupt("sealed value is not bytes")
    blob = bytes(blob)
    need = len(_SEAL_MAGIC) + _NONCE_LEN + _TAG_LEN
    if len(blob) < need or not hmac.compare_digest(blob[:len(_SEAL_MAGIC)], _SEAL_MAGIC):
        raise StateCorrupt("sealed value is not an operator-state blob")
    off = len(_SEAL_MAGIC)
    nonce = blob[off:off + _NONCE_LEN]
    off += _NONCE_LEN
    tag = blob[off:off + _TAG_LEN]
    ct = blob[off + _TAG_LEN:]
    expect = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise StateCorrupt("sealed value failed authentication")
    return _xor_stream(enc_key, nonce, ct)


def campaign_state_id(campaign_id: Optional[str]) -> str:
    """Normalise a campaign id. Empty becomes the no-campaign bucket."""
    cid = str(campaign_id or "").strip() or _NONE_CAMPAIGN
    if not _CAMP_RE.match(cid):
        raise ValueError("campaign id is not a safe token")
    return cid


def _blob(row: Optional[sqlite3.Row]) -> Optional[bytes]:
    if row is None:
        return None
    raw = row["ciphertext"]
    if isinstance(raw, memoryview):
        return bytes(raw)
    if isinstance(raw, bytes):
        return raw
    raise StateCorrupt("sealed value is not bytes")


def set_llm_key(conn: sqlite3.Connection, username: str, key: str) -> None:
    """Store one Open WebUI token, or delete the row when `key` is empty."""
    name = normalise_username(username)
    token = (key or "").strip()
    if not token:
        conn.execute("DELETE FROM operator_llm_keys WHERE username = ?", (name,))
        conn.commit()
        return
    if len(token) > LLM_KEY_MAX or "\x00" in token or "\n" in token or "\r" in token:
        raise ValueError("API key is empty, too long, or contains a control character")
    blob = seal(token.encode("utf-8"))
    conn.execute(
        "INSERT INTO operator_llm_keys (username, ciphertext, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(username) DO UPDATE SET ciphertext = excluded.ciphertext, "
        "updated_at = excluded.updated_at",
        (name, blob, time.time()),
    )
    conn.commit()


def get_llm_key(conn: sqlite3.Connection, username: str) -> str:
    """The operator's token, or '' when none is stored.

    StateCorrupt means a row exists and did not open. Callers must not replace
    that row with an empty value.
    """
    name = normalise_username(username)
    row = conn.execute(
        "SELECT ciphertext FROM operator_llm_keys WHERE username = ?", (name,)
    ).fetchone()
    blob = _blob(row)
    if blob is None:
        return ""
    try:
        return open_sealed(blob).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StateCorrupt("sealed API key is not text") from exc


def _clip_str(value: Any, limit: int) -> Optional[str]:
    if not isinstance(value, str):
        return None
    return value[:limit]


def clean_transcript(payload: Any) -> Dict[str, Any]:
    """Keep the two lists the Prompt tab replays, and refuse an oversize body."""
    if not isinstance(payload, dict):
        raise ValueError("transcript must be an object")
    hist = payload.get("chatHistory") or []
    log = payload.get("chatLog") or []
    if not isinstance(hist, list) or not isinstance(log, list):
        raise ValueError("transcript lists are required")
    if len(hist) > 400 or len(log) > 2000:
        raise StateTooLarge("transcript has too many entries")
    clean_hist: List[Dict[str, Any]] = []
    for item in hist:
        if not isinstance(item, dict):
            continue
        role = _clip_str(item.get("role"), 32) or ""
        content = item.get("content")
        if not isinstance(content, str):
            continue
        if role not in _HIST_ROLES:
            continue
        clean_hist.append({"role": role, "content": content[:200000]})
    clean_log: List[Dict[str, Any]] = []
    for item in log:
        if not isinstance(item, dict):
            continue
        role = _clip_str(item.get("role"), 32) or ""
        if role not in _LOG_ROLES:
            continue
        entry: Dict[str, Any] = {"role": role}
        for src, dest, limit in (
            ("ts", "ts", 40),
            ("content", "content", 200000),
            ("name", "name", 120),
            ("outcome", "outcome", 4000),
            ("model", "model", 200),
        ):
            text = _clip_str(item.get(src), limit)
            if text is not None:
                entry[dest] = text
        if "args" in item:
            entry["args"] = item["args"]
        if "result" in item:
            entry["result"] = item["result"]
        if isinstance(item.get("usage"), dict):
            entry["usage"] = item["usage"]
        clean_log.append(entry)
    body = {"chatHistory": clean_hist, "chatLog": clean_log}
    try:
        raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError("transcript is not JSON") from exc
    if len(raw) > TRANSCRIPT_MAX_BYTES:
        raise StateTooLarge("transcript exceeds the 1.5 MB campaign cap")
    return body


def set_transcript(conn: sqlite3.Connection, username: str, campaign_id: str,
                   payload: Any) -> None:
    """Store one campaign transcript. `payload` None deletes the row."""
    name = normalise_username(username)
    cid = campaign_state_id(campaign_id)
    if payload is None:
        conn.execute(
            "DELETE FROM operator_transcripts WHERE username = ? AND campaign_id = ?",
            (name, cid),
        )
        conn.commit()
        return
    body = clean_transcript(payload)
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    blob = seal(raw)
    conn.execute(
        "INSERT INTO operator_transcripts (username, campaign_id, ciphertext, updated_at) "
        "VALUES (?, ?, ?, ?) "
        "ON CONFLICT(username, campaign_id) DO UPDATE SET ciphertext = excluded.ciphertext, "
        "updated_at = excluded.updated_at",
        (name, cid, blob, time.time()),
    )
    conn.commit()


def get_transcript(conn: sqlite3.Connection, username: str,
                   campaign_id: str) -> Optional[Dict[str, Any]]:
    """The operator's transcript for one campaign, or None.

    StateCorrupt means a row exists and did not open.
    """
    name = normalise_username(username)
    cid = campaign_state_id(campaign_id)
    row = conn.execute(
        "SELECT ciphertext FROM operator_transcripts WHERE username = ? AND campaign_id = ?",
        (name, cid),
    ).fetchone()
    blob = _blob(row)
    if blob is None:
        return None
    try:
        data = json.loads(open_sealed(blob).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateCorrupt("sealed transcript is not JSON") from exc
    if not isinstance(data, dict):
        raise StateCorrupt("sealed transcript is not an object")
    return data


def delete_transcript(conn: sqlite3.Connection, username: str, campaign_id: str) -> None:
    set_transcript(conn, username, campaign_id, None)
