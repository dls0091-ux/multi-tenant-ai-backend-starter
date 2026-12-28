"""Team lifecycle: creation, join codes (hashed at rest, rotating, expiring,
disable-able), team join lock, and per-user join failure lockout."""
import datetime
import hashlib
import re
import secrets

import db
import quota
import settings
from errors import ApiError

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I lookalikes
CODE_LENGTH = 8


def _normalize_code(raw: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", raw.upper())


def _hash_code(raw: str) -> str:
    return hashlib.sha256(_normalize_code(raw).encode("utf-8")).hexdigest()


def _generate_code() -> str:
    body = "".join(secrets.choice(CODE_ALPHABET) for _ in range(CODE_LENGTH))
    return f"{body[:4]}-{body[4:]}"


def get_team(conn, team_id: int):
    return conn.execute("SELECT * FROM teams WHERE id = ?", (team_id,)).fetchone()


def membership(conn, user_id: int):
    return conn.execute("SELECT team_id, role FROM team_members WHERE user_id = ?", (user_id,)).fetchone()


def _require_owner(actor: dict) -> None:
    if actor.get("team_role") != "owner" or actor.get("team_id") is None:
        raise ApiError(403, "FORBIDDEN", "Team owner role required for this action.")


def public_team(conn, team_row) -> dict:
    member_count = conn.execute(
        "SELECT COUNT(*) AS c FROM team_members WHERE team_id = ?", (team_row["id"],)
    ).fetchone()["c"]
    return {
        "id": team_row["id"],
        "name": team_row["name"],
        "created_at": team_row["created_at"],
        "member_count": member_count,
        "join_code_status": team_row["join_code_status"],
        "join_code_expires_at": team_row["join_code_expires_at"],
        "join_locked": bool(team_row["join_locked"]),
    }


def _team_with_role(conn, team_row, role: str) -> dict:
    out = public_team(conn, team_row)
    out["role"] = role
    return out


def team_detail(conn, actor: dict) -> dict:
    if actor.get("team_id") is None:
        raise ApiError(403, "NO_TEAM", "You do not belong to a team yet. Create one or join with a code.")
    row = get_team(conn, actor["team_id"])
    if row is None:
        raise ApiError(403, "NO_TEAM", "You do not belong to a team yet.")
    return _team_with_role(conn, row, actor.get("team_role"))


def create_team(conn, actor: dict, name: str) -> dict:
    if membership(conn, actor["user"]["id"]) is not None:
        raise ApiError(409, "ALREADY_IN_TEAM", "This account already belongs to a team.")
    code = _generate_code()
    now = db.now_iso()
    cur = conn.execute(
        "INSERT INTO teams (name, created_by, join_code_hash, join_code_status, join_code_expires_at, "
        "join_locked, created_at) VALUES (?,?,?,'active',NULL,0,?)",
        (name, actor["user"]["id"], _hash_code(code), now),
    )
    team_id = cur.lastrowid
    conn.execute(
        "INSERT INTO team_members (team_id, user_id, role, joined_at) VALUES (?,?,'owner',?)",
        (team_id, actor["user"]["id"], now),
    )
    quota.ensure_limits(conn, team_id)
    return {
        "team": _team_with_role(conn, get_team(conn, team_id), "owner"),
        "join_code": code,
        "join_code_expires_at": None,
    }


def _get_guard(conn, user_id: int):
    return conn.execute("SELECT * FROM join_guard WHERE user_id = ?", (user_id,)).fetchone()


def _record_join_failure(conn, user_id: int, now) -> int:
    """Returns the failure count, or 0 when this failure triggered the lock."""
    row = _get_guard(conn, user_id)
    fails = (row["fail_count"] if row else 0) + 1
    stamp = db.iso(now)
    if fails >= settings.JOIN_MAX_FAILS:
        until = db.iso(now + datetime.timedelta(seconds=settings.JOIN_LOCK_SECONDS))
        conn.execute(
            "INSERT INTO join_guard (user_id, fail_count, locked_until, updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT(user_id) DO UPDATE SET fail_count = 0, locked_until = excluded.locked_until, "
            "updated_at = excluded.updated_at",
            (user_id, 0, until, stamp),
        )
        return 0
    conn.execute(
        "INSERT INTO join_guard (user_id, fail_count, locked_until, updated_at) VALUES (?,?,NULL,?) "
        "ON CONFLICT(user_id) DO UPDATE SET fail_count = excluded.fail_count, updated_at = excluded.updated_at",
        (user_id, fails, stamp),
    )
    return fails


def join_team(conn, actor: dict, code: str) -> dict:
    user_id = actor["user"]["id"]
    if membership(conn, user_id) is not None:
        raise ApiError(409, "ALREADY_IN_TEAM", "This account already belongs to a team.")
    now = db.utcnow()

    guard = _get_guard(conn, user_id)
    if guard is not None and guard["locked_until"]:
        try:
            locked_until = db.parse_iso(guard["locked_until"])
        except ValueError:
            locked_until = None
        if locked_until and locked_until > now:
            retry = int((locked_until - now).total_seconds()) + 1
            raise ApiError(
                423, "JOIN_LOCKED", "Too many failed join attempts. Try again later.",
                retry_after_seconds=retry,
            )

    team = None
    if len(_normalize_code(code)) >= 6:
        team = conn.execute(
            "SELECT * FROM teams WHERE join_code_hash = ?", (_hash_code(code),)
        ).fetchone()

    code_active = team is not None and team["join_code_status"] == "active"
    if code_active and team["join_code_expires_at"]:
        try:
            code_active = db.parse_iso(team["join_code_expires_at"]) > now
        except ValueError:
            code_active = False

    if not code_active:
        fails = _record_join_failure(conn, user_id, now)
        if fails == 0:
            raise ApiError(
                423, "JOIN_LOCKED",
                "Too many failed join attempts. Account temporarily locked for joining.",
                retry_after_seconds=settings.JOIN_LOCK_SECONDS,
            )
        raise ApiError(
            400, "INVALID_JOIN_CODE", "Join code is not valid.",
            attempts_remaining=settings.JOIN_MAX_FAILS - fails,
        )

    if team["join_locked"]:
        raise ApiError(403, "JOIN_CLOSED", "This team is not accepting new members.")

    conn.execute("DELETE FROM join_guard WHERE user_id = ?", (user_id,))
    conn.execute(
        "INSERT INTO team_members (team_id, user_id, role, joined_at) VALUES (?,?,'member',?)",
        (team["id"], user_id, db.now_iso()),
    )
    return {"team": _team_with_role(conn, team, "member")}


def rotate_join_code(conn, actor: dict, expires_in_seconds: int | None) -> dict:
    _require_owner(actor)
    now = db.utcnow()
    expires_at = db.iso(now + datetime.timedelta(seconds=expires_in_seconds)) if expires_in_seconds else None
    code = _generate_code()
    conn.execute(
        "UPDATE teams SET join_code_hash = ?, join_code_status = 'active', join_code_expires_at = ? "
        "WHERE id = ?",
        (_hash_code(code), expires_at, actor["team_id"]),
    )
    row = get_team(conn, actor["team_id"])
    return {
        "team": _team_with_role(conn, row, actor["team_role"]),
        "join_code": code,
        "join_code_expires_at": expires_at,
    }


def set_join_code_status(conn, actor: dict, status: str) -> dict:
    _require_owner(actor)
    if status not in ("active", "disabled"):
        raise ApiError(400, "VALIDATION", "'status' must be 'active' or 'disabled'.", field="status")
    conn.execute("UPDATE teams SET join_code_status = ? WHERE id = ?", (status, actor["team_id"]))
    row = get_team(conn, actor["team_id"])
    return {"team": _team_with_role(conn, row, actor["team_role"])}


def set_join_lock(conn, actor: dict, locked: bool) -> dict:
    _require_owner(actor)
    conn.execute("UPDATE teams SET join_locked = ? WHERE id = ?", (1 if locked else 0, actor["team_id"]))
    row = get_team(conn, actor["team_id"])
    return {"team": _team_with_role(conn, row, actor["team_role"])}
