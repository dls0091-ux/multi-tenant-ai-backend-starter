"""SQLite data layer.

The local starter stores every tenant-owned row with an explicit ``team_id``
column. The same predicate (``team_id = current_team``) that PostgreSQL Row
Level Security enforces in ``db/rls_policies.sql`` is enforced here by
``tenant.py``, so the isolation model can be exercised without a database
server. See ``db/postgres_schema.sql`` for the equivalent PostgreSQL DDL.
"""
import datetime
import os
import sqlite3

import settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_user ON auth_tokens(user_id);

CREATE TABLE IF NOT EXISTS teams (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created_by INTEGER NOT NULL REFERENCES users(id),
  join_code_hash TEXT,
  join_code_status TEXT NOT NULL DEFAULT 'active' CHECK (join_code_status IN ('active', 'disabled')),
  join_code_expires_at TEXT,
  join_locked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_teams_join_code ON teams(join_code_hash);

CREATE TABLE IF NOT EXISTS team_members (
  team_id INTEGER NOT NULL REFERENCES teams(id),
  user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'member')),
  joined_at TEXT NOT NULL,
  PRIMARY KEY (team_id, user_id)
);

CREATE TABLE IF NOT EXISTS join_guard (
  user_id INTEGER PRIMARY KEY REFERENCES users(id),
  fail_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  updated_at TEXT NOT NULL
);

-- Login failure guard keyed by a SHA-256 digest of the normalized email, so a
-- failed sign-in for an unregistered email is throttled and locked exactly
-- like one for a registered email (no account-enumeration signal).
CREATE TABLE IF NOT EXISTS login_guard (
  email_key TEXT PRIMARY KEY,
  fail_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS team_limits (
  team_id INTEGER PRIMARY KEY REFERENCES teams(id),
  daily_requests INTEGER NOT NULL DEFAULT 50,
  monthly_tokens INTEGER NOT NULL DEFAULT 200000,
  monthly_spend_cap_usd REAL NOT NULL DEFAULT 5.0,
  max_concurrent_requests INTEGER NOT NULL DEFAULT 4
);

CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  team_id INTEGER NOT NULL REFERENCES teams(id),
  created_by INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_team ON notes(team_id);

CREATE TABLE IF NOT EXISTS usage_daily (
  team_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  requests INTEGER NOT NULL DEFAULT 0,
  tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (team_id, day)
);

CREATE TABLE IF NOT EXISTS usage_monthly (
  team_id INTEGER NOT NULL,
  month TEXT NOT NULL,
  requests INTEGER NOT NULL DEFAULT 0,
  tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  PRIMARY KEY (team_id, month)
);

CREATE TABLE IF NOT EXISTS usage_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  team_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  day TEXT NOT NULL,
  month TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  model TEXT NOT NULL,
  status TEXT NOT NULL,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  request_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_usage_ledger_team ON usage_ledger(team_id, created_at);

CREATE TABLE IF NOT EXISTS inflight_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  team_id INTEGER NOT NULL,
  started_at TEXT NOT NULL,
  reserved_tokens INTEGER NOT NULL DEFAULT 0,
  reserved_cost_usd REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_inflight_team ON inflight_requests(team_id);

CREATE TABLE IF NOT EXISTS ai_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  request_id TEXT,
  team_id INTEGER,
  user_id INTEGER,
  model TEXT,
  mode TEXT NOT NULL DEFAULT 'mock',
  stream INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL,
  prompt_tokens INTEGER NOT NULL DEFAULT 0,
  completion_tokens INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  latency_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  user_id INTEGER,
  team_id INTEGER,
  action TEXT NOT NULL,
  detail TEXT
);
"""


def utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def now_iso() -> str:
    return iso(utcnow())


def parse_iso(text: str) -> datetime.datetime:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("empty timestamp")
    raw = text.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    dt = datetime.datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def day_key(dt: datetime.datetime | None = None) -> str:
    return (dt or utcnow()).strftime("%Y-%m-%d")


def month_key(dt: datetime.datetime | None = None) -> str:
    return (dt or utcnow()).strftime("%Y-%m")


def connect() -> sqlite3.Connection:
    parent = os.path.dirname(settings.DB_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(settings.DB_PATH, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def _migrate(conn: sqlite3.Connection) -> None:
    """Additive migrations for databases created by an older version."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(inflight_requests)").fetchall()}
    if "reserved_tokens" not in columns:
        conn.execute("ALTER TABLE inflight_requests ADD COLUMN reserved_tokens INTEGER NOT NULL DEFAULT 0")
    if "reserved_cost_usd" not in columns:
        conn.execute("ALTER TABLE inflight_requests ADD COLUMN reserved_cost_usd REAL NOT NULL DEFAULT 0")


def init_db() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
    finally:
        conn.close()
