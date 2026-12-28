"""Configuration read from environment variables once at process start.

Nothing in this module is a secret value. The AI provider key is read only by
mock_ai.py (from AI_PROVIDER_API_KEY) and is never included in any response.
"""
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw not in (None, "") else default


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    return float(raw) if raw not in (None, "") else default


HOST = os.environ.get("HOST", "127.0.0.1")
PORT = _int("PORT", 8080)
DB_PATH = os.environ.get("DB_PATH") or os.path.join(BASE_DIR, "data", "app.db")

# HTTP body limits (bytes)
MAX_BODY_BYTES = _int("MAX_BODY_BYTES", 65536)
MAX_DISCARD_BYTES = _int("MAX_DISCARD_BYTES", 20 * 1024 * 1024)

# Operator key for /api/admin/* endpoints. Empty string = admin API disabled.
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")

# Auth / session policy
SESSION_TTL_SECONDS = _int("SESSION_TTL_SECONDS", 24 * 3600)
LOGIN_MAX_FAILS = _int("LOGIN_MAX_FAILS", 5)
LOGIN_LOCK_SECONDS = _int("LOGIN_LOCK_SECONDS", 300)

# Team join policy
JOIN_MAX_FAILS = _int("JOIN_MAX_FAILS", 5)
JOIN_LOCK_SECONDS = _int("JOIN_LOCK_SECONDS", 300)
JOIN_CODE_MAX_TTL_SECONDS = _int("JOIN_CODE_MAX_TTL_SECONDS", 86400)

# Default per-team quota (can be changed per team through the admin API)
DEFAULT_DAILY_REQUESTS = _int("DEFAULT_DAILY_REQUESTS", 50)
DEFAULT_MONTHLY_TOKENS = _int("DEFAULT_MONTHLY_TOKENS", 200_000)
DEFAULT_MONTHLY_SPEND_CAP_USD = _float("DEFAULT_MONTHLY_SPEND_CAP_USD", 5.0)
DEFAULT_MAX_CONCURRENT_REQUESTS = _int("DEFAULT_MAX_CONCURRENT_REQUESTS", 4)

# In-flight request slots older than this are treated as stale and reclaimed.
INFLIGHT_TTL_SECONDS = _int("INFLIGHT_TTL_SECONDS", 120)
