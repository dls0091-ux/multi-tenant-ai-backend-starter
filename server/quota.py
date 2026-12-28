"""Per-team usage limits: daily requests, monthly tokens, monthly spend cap
and concurrent in-flight requests.

Reservation is atomic and *pre-emptive*: before the AI provider is called the
server estimates the worst case for this request

    estimated_tokens   = estimate_tokens(prompt) + max_output_tokens
    estimated_cost_usd = pricing(input estimate, max_output_tokens)

and, inside one process-level lock + SQLite ``BEGIN IMMEDIATE`` transaction,
checks

    used_tokens + reserved_tokens + estimated_tokens <= monthly_token_limit
    used_cost   + reserved_cost   + estimated_cost   <= monthly_spend_cap_usd
    (plus the daily request limit and the concurrent in-flight limit)

and reserves the estimate (columns ``reserved_tokens`` / ``reserved_cost_usd``
on ``inflight_requests``). On denial the caller gets 429 QUOTA_EXCEEDED before
any provider call, so nothing is used. On completion the reservation is
settled: only the *actual* tokens/cost are added to the monthly counters
(charge() deletes the in-flight row, so an estimate larger than the actual
usage is automatically returned). Provider error / timeout frees the whole
reservation and gives the request counter back; a client disconnect frees the
whole token/cost reservation. If the provider ever reports more than was
reserved, the overshoot is recorded in ``audit_log`` (``quota_overshoot``) and
the real usage is still accounted.

Concurrency safety is verified by tests/test_quota_concurrency.py and
tests/test_quota_reservation.py.

In PostgreSQL this maps to the ``reserve_ai_quota`` / ``charge_ai_usage`` /
``release_ai_reservation`` functions with the same single-transaction logic
(see db/postgres_schema.sql; reference DDL, not executed here).
"""
import datetime
import threading

import db
import mock_ai
import settings
from errors import ApiError

_LOCK = threading.Lock()
_COST_EPSILON = 1e-12


def estimate_request(prompt: str, max_output_tokens: int) -> dict:
    """Worst-case token and cost estimate for one AI request.

    Uses the same pricing table / token estimator as the provider adapter, and
    the larger of the requested output cap and the server-side hard cap is not
    used: the output cap is clamped to ``mock_ai.MAX_OUTPUT_TOKENS`` so an
    oversized estimate cannot be requested.
    """
    prompt_tokens = mock_ai.estimate_tokens(prompt)
    max_out = min(max(int(max_output_tokens), 0), mock_ai.MAX_OUTPUT_TOKENS)
    estimated_tokens = prompt_tokens + max_out
    estimated_cost_usd = mock_ai.cost_usd(prompt_tokens, max_out)
    return {
        "prompt_tokens_estimate": prompt_tokens,
        "max_output_tokens": max_out,
        "estimated_tokens": estimated_tokens,
        "estimated_cost_usd": estimated_cost_usd,
    }


def _next_day_reset(now: datetime.datetime) -> str:
    nxt = (now + datetime.timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return db.iso(nxt)


def _next_month_reset(now: datetime.datetime) -> str:
    first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    nxt = (first + datetime.timedelta(days=32)).replace(day=1)
    return db.iso(nxt)


def ensure_limits(conn, team_id: int):
    conn.execute(
        "INSERT INTO team_limits (team_id, daily_requests, monthly_tokens, monthly_spend_cap_usd, "
        "max_concurrent_requests) VALUES (?,?,?,?,?) ON CONFLICT(team_id) DO NOTHING",
        (
            team_id,
            settings.DEFAULT_DAILY_REQUESTS,
            settings.DEFAULT_MONTHLY_TOKENS,
            settings.DEFAULT_MONTHLY_SPEND_CAP_USD,
            settings.DEFAULT_MAX_CONCURRENT_REQUESTS,
        ),
    )
    return conn.execute("SELECT * FROM team_limits WHERE team_id = ?", (team_id,)).fetchone()


def reserve(conn, team_id: int, *, estimated_tokens: int, estimated_cost_usd: float) -> dict:
    """Atomically check limits and reserve one request slot plus the worst-case
    token/cost estimate for it.

    Returns {"slot_id", "day", "month", "reserved_tokens", "reserved_cost_usd"}
    on success; raises 429 QUOTA_EXCEEDED (before any provider call) otherwise.
    The caller must finish with charge() or release().
    """
    est_tokens = max(int(estimated_tokens), 0)
    est_cost = round(max(float(estimated_cost_usd), 0.0), 10)

    denial = None
    slot_id = None
    day = month = None
    with _LOCK:
        conn.execute("BEGIN IMMEDIATE")
        try:
            now = db.utcnow()
            day, month = db.day_key(now), db.month_key(now)
            limits = ensure_limits(conn, team_id)

            cutoff = db.iso(now - datetime.timedelta(seconds=settings.INFLIGHT_TTL_SECONDS))
            # Stale slots are reclaimed together with their reservation.
            conn.execute(
                "DELETE FROM inflight_requests WHERE team_id = ? AND started_at < ?", (team_id, cutoff)
            )
            inflight_row = conn.execute(
                "SELECT COUNT(*) AS c, COALESCE(SUM(reserved_tokens), 0) AS rt, "
                "COALESCE(SUM(reserved_cost_usd), 0.0) AS rc "
                "FROM inflight_requests WHERE team_id = ?",
                (team_id,),
            ).fetchone()
            inflight = int(inflight_row["c"])
            reserved_tokens = int(inflight_row["rt"])
            reserved_cost = float(inflight_row["rc"])

            daily = conn.execute(
                "SELECT * FROM usage_daily WHERE team_id = ? AND day = ?", (team_id, day)
            ).fetchone()
            monthly = conn.execute(
                "SELECT * FROM usage_monthly WHERE team_id = ? AND month = ?", (team_id, month)
            ).fetchone()
            daily_requests = daily["requests"] if daily else 0
            monthly_tokens = monthly["tokens"] if monthly else 0
            monthly_cost = float(monthly["cost_usd"]) if monthly else 0.0

            if inflight >= limits["max_concurrent_requests"]:
                denial = {"scope": "concurrent_requests", "limit": limits["max_concurrent_requests"],
                          "used": inflight, "reset_at": None}
            elif daily_requests + 1 > limits["daily_requests"]:
                denial = {"scope": "daily_requests", "limit": limits["daily_requests"],
                          "used": daily_requests, "reset_at": _next_day_reset(now)}
            elif monthly_tokens + reserved_tokens + est_tokens > limits["monthly_tokens"]:
                denial = {"scope": "monthly_tokens", "limit": limits["monthly_tokens"],
                          "used": monthly_tokens, "reserved": reserved_tokens, "requested": est_tokens,
                          "reset_at": _next_month_reset(now)}
            elif monthly_cost + reserved_cost + est_cost > limits["monthly_spend_cap_usd"] + _COST_EPSILON:
                denial = {"scope": "monthly_spend", "limit": limits["monthly_spend_cap_usd"],
                          "used": round(monthly_cost, 8), "reserved": round(reserved_cost, 8),
                          "requested": est_cost, "reset_at": _next_month_reset(now)}

            if denial is not None:
                conn.execute("ROLLBACK")
            else:
                cur = conn.execute(
                    "INSERT INTO inflight_requests (team_id, started_at, reserved_tokens, reserved_cost_usd) "
                    "VALUES (?, ?, ?, ?)",
                    (team_id, db.iso(now), est_tokens, est_cost),
                )
                slot_id = cur.lastrowid
                conn.execute(
                    "INSERT INTO usage_daily (team_id, day, requests, tokens, cost_usd) VALUES (?,?,1,0,0) "
                    "ON CONFLICT(team_id, day) DO UPDATE SET requests = requests + 1",
                    (team_id, day),
                )
                conn.execute(
                    "INSERT INTO usage_monthly (team_id, month, requests, tokens, cost_usd) VALUES (?,?,1,0,0) "
                    "ON CONFLICT(team_id, month) DO UPDATE SET requests = requests + 1",
                    (team_id, month),
                )
                conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise

    if denial is not None:
        raise ApiError(
            429, "QUOTA_EXCEEDED",
            f"Team {denial['scope']} limit reached. Try again after the reset time or ask the operator "
            "to raise the limit.",
            **denial,
        )
    return {"slot_id": slot_id, "day": day, "month": month,
            "reserved_tokens": est_tokens, "reserved_cost_usd": est_cost}


def charge(conn, team_id: int, slot_id: int, user_id: int, *, day: str, month: str, endpoint: str,
           model: str, prompt_tokens: int, completion_tokens: int, cost_usd: float,
           request_id: str | None = None, status: str = "ok",
           reserved_tokens: int | None = None, reserved_cost_usd: float | None = None) -> dict:
    """Finalize a reserved request: record the ACTUAL tokens/cost and free the
    in-flight slot. Whatever was reserved beyond the actual usage is released
    implicitly because the reservation lives on the in-flight row that is
    deleted here. If the actual usage exceeds the reservation, an audit entry
    is written (the real usage is still accounted, never hidden).
    """
    tokens = int(prompt_tokens) + int(completion_tokens)
    cost = round(float(cost_usd), 10)
    with _LOCK:
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(
                "SELECT reserved_tokens, reserved_cost_usd FROM inflight_requests WHERE id = ? AND team_id = ?",
                (slot_id, team_id),
            ).fetchone()
            if row is not None:
                held_tokens = int(row["reserved_tokens"])
                held_cost = float(row["reserved_cost_usd"])
            else:  # stale slot reclaimed after INFLIGHT_TTL_SECONDS; use what the caller reserved
                held_tokens = int(reserved_tokens or 0)
                held_cost = float(reserved_cost_usd or 0.0)

            conn.execute("DELETE FROM inflight_requests WHERE id = ? AND team_id = ?", (slot_id, team_id))
            conn.execute(
                "UPDATE usage_daily SET tokens = tokens + ?, cost_usd = round(cost_usd + ?, 10) "
                "WHERE team_id = ? AND day = ?",
                (tokens, cost, team_id, day),
            )
            conn.execute(
                "UPDATE usage_monthly SET tokens = tokens + ?, cost_usd = round(cost_usd + ?, 10) "
                "WHERE team_id = ? AND month = ?",
                (tokens, cost, team_id, month),
            )
            conn.execute(
                "INSERT INTO usage_ledger (team_id, user_id, created_at, day, month, endpoint, model, status, "
                "prompt_tokens, completion_tokens, cost_usd, request_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (team_id, user_id, db.now_iso(), day, month, endpoint, model, status,
                 prompt_tokens, completion_tokens, cost, request_id),
            )
            overshoot_tokens = max(0, tokens - held_tokens)
            overshoot_cost = max(0.0, cost - held_cost)
            if overshoot_tokens > 0 or overshoot_cost > _COST_EPSILON:
                conn.execute(
                    "INSERT INTO audit_log (ts, user_id, team_id, action, detail) VALUES (?,?,?,?,?)",
                    (db.now_iso(), user_id, team_id, "quota_overshoot",
                     (f"request_id:{request_id} tokens:{tokens}>{held_tokens} "
                      f"cost_usd:{cost}>{round(held_cost, 10)}")[:500]),
                )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
    return {
        "tokens": tokens,
        "cost_usd": cost,
        "reserved_tokens": held_tokens,
        "reserved_cost_usd": round(held_cost, 10),
        "released_tokens": max(0, held_tokens - tokens),
        "released_cost_usd": round(max(0.0, held_cost - cost), 10),
        "overshoot_tokens": overshoot_tokens,
        "overshoot_cost_usd": round(overshoot_cost, 10),
    }


def release(conn, team_id: int, slot_id: int, day: str, month: str) -> None:
    """Give back the reserved request and the whole token/cost reservation when
    the AI call produced no usage (provider error / timeout / server error)."""
    with _LOCK:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM inflight_requests WHERE id = ? AND team_id = ?", (slot_id, team_id))
            conn.execute(
                "UPDATE usage_daily SET requests = max(requests - 1, 0) WHERE team_id = ? AND day = ?",
                (team_id, day),
            )
            conn.execute(
                "UPDATE usage_monthly SET requests = max(requests - 1, 0) WHERE team_id = ? AND month = ?",
                (team_id, month),
            )
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise


def summary(conn, team_id: int) -> dict:
    now = db.utcnow()
    day, month = db.day_key(now), db.month_key(now)
    limits = ensure_limits(conn, team_id)
    daily = conn.execute(
        "SELECT * FROM usage_daily WHERE team_id = ? AND day = ?", (team_id, day)
    ).fetchone()
    monthly = conn.execute(
        "SELECT * FROM usage_monthly WHERE team_id = ? AND month = ?", (team_id, month)
    ).fetchone()
    cutoff = db.iso(now - datetime.timedelta(seconds=settings.INFLIGHT_TTL_SECONDS))
    inflight_row = conn.execute(
        "SELECT COUNT(*) AS c, COALESCE(SUM(reserved_tokens), 0) AS rt, "
        "COALESCE(SUM(reserved_cost_usd), 0.0) AS rc "
        "FROM inflight_requests WHERE team_id = ? AND started_at >= ?",
        (team_id, cutoff),
    ).fetchone()
    inflight = int(inflight_row["c"])
    reserved_tokens = int(inflight_row["rt"])
    reserved_cost = float(inflight_row["rc"])
    daily_requests = daily["requests"] if daily else 0
    monthly_tokens = monthly["tokens"] if monthly else 0
    monthly_cost = float(monthly["cost_usd"]) if monthly else 0.0
    token_limit = limits["monthly_tokens"]
    spend_limit = limits["monthly_spend_cap_usd"]
    return {
        "team_id": team_id,
        "day": day,
        "month": month,
        "daily_requests": {
            "used": daily_requests,
            "limit": limits["daily_requests"],
            "remaining": max(limits["daily_requests"] - daily_requests, 0),
            "reset_at": _next_day_reset(now),
        },
        "daily_tokens": {"used": daily["tokens"] if daily else 0},
        "monthly_requests": {"used": monthly["requests"] if monthly else 0},
        "monthly_tokens": {
            "used": monthly_tokens,
            "reserved": reserved_tokens,
            "limit": token_limit,
            "remaining": max(token_limit - monthly_tokens - reserved_tokens, 0),
            "reset_at": _next_month_reset(now),
        },
        "monthly_spend_usd": {
            "used": round(monthly_cost, 8),
            "reserved": round(reserved_cost, 8),
            "limit": spend_limit,
            "remaining": round(max(spend_limit - monthly_cost - reserved_cost, 0.0), 8),
            "reset_at": _next_month_reset(now),
        },
        "concurrent_requests": {
            "in_flight": inflight,
            "limit": limits["max_concurrent_requests"],
        },
    }


def set_limits(conn, team_id: int, *, daily_requests=None, monthly_tokens=None,
               monthly_spend_cap_usd=None, max_concurrent_requests=None) -> dict:
    ensure_limits(conn, team_id)
    if daily_requests is not None:
        conn.execute("UPDATE team_limits SET daily_requests = ? WHERE team_id = ?", (int(daily_requests), team_id))
    if monthly_tokens is not None:
        conn.execute("UPDATE team_limits SET monthly_tokens = ? WHERE team_id = ?", (int(monthly_tokens), team_id))
    if monthly_spend_cap_usd is not None:
        conn.execute(
            "UPDATE team_limits SET monthly_spend_cap_usd = ? WHERE team_id = ?",
            (float(monthly_spend_cap_usd), team_id),
        )
    if max_concurrent_requests is not None:
        conn.execute(
            "UPDATE team_limits SET max_concurrent_requests = ? WHERE team_id = ?",
            (int(max_concurrent_requests), team_id),
        )
    row = ensure_limits(conn, team_id)
    return {
        "team_id": team_id,
        "daily_requests": row["daily_requests"],
        "monthly_tokens": row["monthly_tokens"],
        "monthly_spend_cap_usd": row["monthly_spend_cap_usd"],
        "max_concurrent_requests": row["max_concurrent_requests"],
    }
