"""Authentication: PBKDF2 password hashes, opaque bearer tokens stored only as
SHA-256 digests, login failure lockout, token expiry and revocation.

Account-enumeration resistance: the sign-in failure path is identical for a
registered email with a wrong password and an unregistered email -- same HTTP
status (401), same error code/message/body keys, same PBKDF2 work (a dummy
hash is verified for unknown emails) and the same lockout behaviour. Lockout
state lives in ``login_guard`` keyed by a SHA-256 digest of the normalized
email, so a non-existent email also locks after LOGIN_MAX_FAILS attempts and
returns the same 423 ACCOUNT_LOCKED body.

Concurrency: the guard read, lock-expiry check, failure increment and
``locked_until`` write run in ONE process lock + SQLite ``BEGIN IMMEDIATE``
transaction (``INSERT ... ON CONFLICT(email_key) DO UPDATE``). A simultaneous
burst of failed sign-ins therefore counts every failure exactly once, commits
the lock the moment the threshold is reached, and can neither lose the lock
nor let a concurrent correct-password request reset or increment the guard
while the key is locked."""
import datetime
import hashlib
import hmac
import secrets
import threading

import db
import settings
from errors import ApiError

PBKDF2_ITERATIONS = 120_000

# Serialises the login_guard read-modify-write sections inside this process;
# the surrounding BEGIN IMMEDIATE transaction makes the same update safe across
# connections and processes (SQLite takes the write lock at BEGIN).
_LOCK = threading.Lock()

# A fixed dummy hash keeps timing similar when the email does not exist.
_DUMMY_SALT = "00" * 16
_DUMMY_HASH = hashlib.pbkdf2_hmac(
    "sha256", b"dummy-password", bytes.fromhex(_DUMMY_SALT), PBKDF2_ITERATIONS
).hex()


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, expected_hex: str) -> bool:
    _, digest = hash_password(password, salt_hex)
    return hmac.compare_digest(digest, expected_hex)


def token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def new_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)
    return raw, token_hash(raw)


def public_user(row) -> dict:
    return {
        "id": row["id"],
        "email": row["email"],
        "display_name": row["display_name"],
        "created_at": row["created_at"],
    }


def create_user(conn, email: str, display_name: str, password: str) -> dict:
    salt, pw_hash = hash_password(password)
    try:
        cur = conn.execute(
            "INSERT INTO users (email, display_name, password_salt, password_hash, created_at) "
            "VALUES (?,?,?,?,?)",
            (email, display_name, salt, pw_hash, db.now_iso()),
        )
    except Exception as exc:
        if "UNIQUE" in str(exc):
            raise ApiError(409, "EMAIL_TAKEN", "An account with this email already exists.")
        raise
    row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    return public_user(row)


def _team_brief(conn, user_id: int):
    row = conn.execute(
        "SELECT t.id, t.name, tm.role FROM team_members tm JOIN teams t ON t.id = tm.team_id "
        "WHERE tm.user_id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        return None
    return {"id": row["id"], "name": row["name"], "role": row["role"]}


def _issue_token(conn, user_id: int) -> tuple[str, str]:
    raw, digest = new_token()
    now = db.utcnow()
    expires = now + datetime.timedelta(seconds=settings.SESSION_TTL_SECONDS)
    conn.execute(
        "INSERT INTO auth_tokens (token_hash, user_id, created_at, expires_at, revoked) VALUES (?,?,?,?,0)",
        (digest, user_id, db.iso(now), db.iso(expires)),
    )
    return raw, db.iso(expires)


def _email_key(email: str) -> str:
    return hashlib.sha256(email.lower().encode("utf-8")).hexdigest()


def _invalid_credentials(attempts_remaining: int) -> ApiError:
    # One constructor for both the known-email and unknown-email path, so the
    # serialized body has identical keys and identical bytes.
    return ApiError(
        401, "INVALID_CREDENTIALS", "Email or password is incorrect.",
        attempts_remaining=attempts_remaining,
    )


def _account_locked(retry_after_seconds: int) -> ApiError:
    return ApiError(
        423, "ACCOUNT_LOCKED", "Too many failed sign-in attempts. Try again later.",
        retry_after_seconds=retry_after_seconds,
    )


def _login_guard(conn, email_key: str):
    return conn.execute("SELECT * FROM login_guard WHERE email_key = ?", (email_key,)).fetchone()


def _parse_locked_until(guard):
    if guard is None or not guard["locked_until"]:
        return None
    try:
        return db.parse_iso(guard["locked_until"])
    except ValueError:
        return None


def _retry_after_seconds(locked_until, now) -> int:
    return int((locked_until - now).total_seconds()) + 1


def _locked_retry_now(conn, email_key: str):
    """Read-only fast check before the PBKDF2 work.

    Returns retry_after_seconds when the key is currently locked, else None.
    The authoritative check is repeated inside the serialised transaction after
    the password verification, so a lock set concurrently always wins.
    """
    locked_until = _parse_locked_until(_login_guard(conn, email_key))
    if locked_until is None:
        return None
    now = db.utcnow()
    if locked_until > now:
        return _retry_after_seconds(locked_until, now)
    return None


def _record_login_failure(conn, email_key: str) -> dict:
    """Atomically count one failed sign-in for this email key.

    The guard read, lock-expiry decision, increment and ``locked_until`` write
    are ONE process lock + ``BEGIN IMMEDIATE`` transaction and are committed
    before returning. Concurrent requests therefore cannot interleave: every
    failure is counted exactly once (no duplicated ``attempts_remaining``), the
    threshold commits the lock immediately, and a request that runs after the
    threshold sees the committed lock and leaves the row untouched.

    Returns {"locked": bool, "attempts_remaining": int, "retry_after_seconds": int}.
    Applies to registered and unregistered emails alike.
    """
    with _LOCK:
        conn.execute("BEGIN IMMEDIATE")
        try:
            now = db.utcnow()
            stamp = db.iso(now)
            guard = _login_guard(conn, email_key)
            locked_until = _parse_locked_until(guard)
            if locked_until is not None and locked_until > now:
                # Locked by a concurrent request: leave the row untouched.
                conn.execute("COMMIT")
                return {"locked": True, "attempts_remaining": 0,
                        "retry_after_seconds": _retry_after_seconds(locked_until, now)}

            # No lock, or a lock whose time has expired (expiry restarts the count).
            prior_fails = int(guard["fail_count"]) if (guard is not None and locked_until is None) else 0
            fails = prior_fails + 1
            if fails >= settings.LOGIN_MAX_FAILS:
                until = db.iso(now + datetime.timedelta(seconds=settings.LOGIN_LOCK_SECONDS))
                conn.execute(
                    "INSERT INTO login_guard (email_key, fail_count, locked_until, updated_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(email_key) DO UPDATE SET fail_count = 0, locked_until = excluded.locked_until, "
                    "updated_at = excluded.updated_at",
                    (email_key, 0, until, stamp),
                )
                conn.execute("COMMIT")
                return {"locked": True, "attempts_remaining": 0,
                        "retry_after_seconds": settings.LOGIN_LOCK_SECONDS}

            conn.execute(
                "INSERT INTO login_guard (email_key, fail_count, locked_until, updated_at) VALUES (?,?,NULL,?) "
                "ON CONFLICT(email_key) DO UPDATE SET fail_count = excluded.fail_count, "
                "locked_until = NULL, updated_at = excluded.updated_at",
                (email_key, fails, stamp),
            )
            # Re-read inside the same transaction to confirm what was written.
            row = _login_guard(conn, email_key)
            if row is None or int(row["fail_count"]) != fails or row["locked_until"] is not None:
                raise RuntimeError("login_guard update did not persist")
            conn.execute("COMMIT")
            return {"locked": False, "attempts_remaining": settings.LOGIN_MAX_FAILS - fails,
                    "retry_after_seconds": 0}
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise


def _raise_login_failure(outcome: dict) -> None:
    if outcome["locked"]:
        raise _account_locked(outcome["retry_after_seconds"])
    raise _invalid_credentials(outcome["attempts_remaining"])


def _complete_login(conn, email_key: str, row) -> dict:
    """Clear the failure guard and issue a token in ONE serialised transaction.

    If a concurrent failure locked the key after this request passed the
    pre-check, the lock wins: the guard is not reset, no token is issued and
    423 ACCOUNT_LOCKED is raised.
    """
    locked_retry = None
    raw = expires_at = None
    with _LOCK:
        conn.execute("BEGIN IMMEDIATE")
        try:
            now = db.utcnow()
            locked_until = _parse_locked_until(_login_guard(conn, email_key))
            if locked_until is not None and locked_until > now:
                conn.execute("COMMIT")
                locked_retry = _retry_after_seconds(locked_until, now)
            else:
                conn.execute("DELETE FROM login_guard WHERE email_key = ?", (email_key,))
                conn.execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (row["id"],))
                raw, expires_at = _issue_token(conn, row["id"])
                conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
    if locked_retry is not None:
        raise _account_locked(locked_retry)
    return {
        "token": raw,
        "token_type": "Bearer",
        "expires_at": expires_at,
        "user": public_user(row),
        "team": _team_brief(conn, row["id"]),
    }


def login(conn, email: str, password: str) -> dict:
    normalized = email.lower()
    email_key = _email_key(normalized)

    # Fast read: an already locked key is refused without spending PBKDF2 work.
    retry = _locked_retry_now(conn, email_key)
    if retry is not None:
        raise _account_locked(retry)

    row = conn.execute("SELECT * FROM users WHERE email = ?", (normalized,)).fetchone()
    if row is None:
        # Same PBKDF2 work as the registered-email path (timing parity), then the
        # exact same atomic failure accounting and response as a wrong password.
        verify_password(password, _DUMMY_SALT, _DUMMY_HASH)
        _raise_login_failure(_record_login_failure(conn, email_key))

    if not verify_password(password, row["password_salt"], row["password_hash"]):
        _raise_login_failure(_record_login_failure(conn, email_key))

    return _complete_login(conn, email_key, row)


def authenticate(conn, raw_token: str | None) -> dict:
    """Resolve a Bearer token into an actor context. Raises 401 for anything invalid."""
    if not raw_token or not isinstance(raw_token, str) or len(raw_token) > 512:
        raise ApiError(401, "UNAUTHENTICATED", "Authentication required.")
    row = conn.execute(
        "SELECT t.token_hash, t.expires_at, t.revoked, u.id, u.email, u.display_name, u.created_at "
        "FROM auth_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?",
        (token_hash(raw_token),),
    ).fetchone()
    if row is None or row["revoked"]:
        raise ApiError(401, "UNAUTHENTICATED", "Invalid or revoked token.")
    try:
        expires = db.parse_iso(row["expires_at"])
    except ValueError:
        raise ApiError(401, "UNAUTHENTICATED", "Invalid session.")
    if expires <= db.utcnow():
        raise ApiError(401, "TOKEN_EXPIRED", "Session expired. Please sign in again.")

    membership = conn.execute(
        "SELECT team_id, role FROM team_members WHERE user_id = ?", (row["id"],)
    ).fetchone()
    user = {
        "id": row["id"],
        "email": row["email"],
        "display_name": row["display_name"],
        "created_at": row["created_at"],
    }
    return {
        "user": user,
        "team_id": membership["team_id"] if membership else None,
        "team_role": membership["role"] if membership else None,
        "token_hash": row["token_hash"],
    }


def logout(conn, actor: dict) -> None:
    conn.execute("UPDATE auth_tokens SET revoked = 1 WHERE token_hash = ?", (actor["token_hash"],))
