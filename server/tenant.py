"""Tenant-scoped data access -- the local Row Level Security (RLS) model.

Every read/write of tenant-owned rows goes through this module. The actor's
team_id comes ONLY from the server-side session (never from a request parameter
or body field), mirroring how the PostgreSQL policies in db/rls_policies.sql
derive the tenant from the session setting.

Isolation contract (verified by tests/test_tenant_isolation.py):
  * list / search  -> SQL always carries ``WHERE team_id = :actor_team``
  * by-id access   -> row exists but belongs to another team
                      -> 403 RLS_DENIED + audit log entry, no row data returned
  * unknown id     -> 404 NOT_FOUND
  * writes         -> team_id is always taken from the session, never the body
"""
import db
from errors import ApiError

NOTE_ESCAPE = "\\"


def audit(conn, actor: dict | None, action: str, detail: str = "", team_id: int | None = None) -> None:
    user_id = actor["user"]["id"] if actor else None
    effective_team = team_id if team_id is not None else (actor["team_id"] if actor else None)
    conn.execute(
        "INSERT INTO audit_log (ts, user_id, team_id, action, detail) VALUES (?,?,?,?,?)",
        (db.now_iso(), user_id, effective_team, action, (detail or "")[:500]),
    )


def require_team(actor: dict) -> int:
    if actor.get("team_id") is None:
        raise ApiError(403, "NO_TEAM", "You must belong to a team to perform this action.")
    return actor["team_id"]


def serialize_note(row) -> dict:
    return {
        "id": row["id"],
        "team_id": row["team_id"],
        "title": row["title"],
        "body": row["body"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _escape_like(text: str) -> str:
    return text.replace(NOTE_ESCAPE, NOTE_ESCAPE * 2).replace("%", NOTE_ESCAPE + "%").replace("_", NOTE_ESCAPE + "_")


def list_notes(conn, actor: dict, q: str | None = None, limit: int = 100) -> list[dict]:
    team_id = require_team(actor)
    limit = max(1, min(int(limit), 200))
    if q:
        like = f"%{_escape_like(q)}%"
        rows = conn.execute(
            f"SELECT * FROM notes WHERE team_id = ? "
            f"AND (title LIKE ? ESCAPE '{NOTE_ESCAPE}' OR body LIKE ? ESCAPE '{NOTE_ESCAPE}') "
            "ORDER BY updated_at DESC, id DESC LIMIT ?",
            (team_id, like, like, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM notes WHERE team_id = ? ORDER BY updated_at DESC, id DESC LIMIT ?",
            (team_id, limit),
        ).fetchall()
    return [serialize_note(r) for r in rows]


def get_note(conn, actor: dict, note_id: int):
    team_id = require_team(actor)
    # Deliberately unfiltered lookup first so a cross-team attempt is an explicit
    # 403 (RLS denial) with an audit entry instead of silently disappearing.
    row = conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if row is None:
        raise ApiError(404, "NOT_FOUND", "Note not found.")
    if row["team_id"] != team_id:
        audit(conn, actor, "rls_denied", f"note:{note_id} owner_team:{row['team_id']}")
        raise ApiError(
            403, "RLS_DENIED", "You do not have access to another team's data.",
            resource="note", resource_id=note_id,
        )
    scoped = conn.execute(
        "SELECT * FROM notes WHERE id = ? AND team_id = ?", (note_id, team_id)
    ).fetchone()
    if scoped is None:
        raise ApiError(404, "NOT_FOUND", "Note not found.")
    return scoped


def create_note(conn, actor: dict, title: str, body: str = "") -> dict:
    team_id = require_team(actor)
    now = db.now_iso()
    cur = conn.execute(
        "INSERT INTO notes (team_id, created_by, title, body, created_at, updated_at) VALUES (?,?,?,?,?,?)",
        (team_id, actor["user"]["id"], title, body, now, now),
    )
    row = conn.execute(
        "SELECT * FROM notes WHERE id = ? AND team_id = ?", (cur.lastrowid, team_id)
    ).fetchone()
    return serialize_note(row)


def update_note(conn, actor: dict, note_id: int, *, title: str | None = None, body: str | None = None) -> dict:
    row = get_note(conn, actor, note_id)
    new_title = row["title"] if title is None else title
    new_body = row["body"] if body is None else body
    conn.execute(
        "UPDATE notes SET title = ?, body = ?, updated_at = ? WHERE id = ? AND team_id = ?",
        (new_title, new_body, db.now_iso(), note_id, actor["team_id"]),
    )
    updated = conn.execute(
        "SELECT * FROM notes WHERE id = ? AND team_id = ?", (note_id, actor["team_id"])
    ).fetchone()
    return serialize_note(updated)


def delete_note(conn, actor: dict, note_id: int) -> dict:
    get_note(conn, actor, note_id)  # RLS check (403 for other teams, 404 when missing)
    conn.execute("DELETE FROM notes WHERE id = ? AND team_id = ?", (note_id, actor["team_id"]))
    return {"deleted": True, "id": note_id}
