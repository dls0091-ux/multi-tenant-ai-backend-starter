#!/usr/bin/env python3
"""Multi-tenant AI API proxy backend starter -- local runnable reference.

Python 3.12 standard library + SQLite only. AI_MODE=mock by default: it runs
without any API key and makes no external or paid AI calls.

What is implemented and exercised by tests/ (python -m unittest discover -s tests):
  1. Auth: register / login / logout, PBKDF2 hashes, opaque bearer tokens, lockout
  2. Teams: create, hashed join code (rotate / expire / disable), join lock
  3. Tenant isolation (RLS model): cross-team by-id access -> 403 + audit log
  4. AI proxy: mock provider, server-side key handling, input validation
  5. SSE streaming: meta / delta / usage / done events, disconnect handling
  6. Quotas: daily requests, monthly tokens, monthly spend cap, concurrency
     with worst-case token/cost pre-reservation and settlement -> 429
  7. Admin API (X-Admin-Key): teams, per-team limits, usage, audit, ai-calls

Run:  python3 server/app.py        (HOST=127.0.0.1, PORT=8080, DB_PATH=data/app.db)
"""
import hmac
import json
import os
import re
import secrets
import signal
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import auth  # noqa: E402
import db  # noqa: E402
import mock_ai  # noqa: E402
import quota  # noqa: E402
import settings  # noqa: E402
import teams  # noqa: E402
import tenant  # noqa: E402
from errors import ApiError  # noqa: E402
from util import (opt_int, opt_number, opt_str, parse_path_id, query_int, query_one,  # noqa: E402
                  req_bool, req_email, req_str)

NOTE_PATH = re.compile(r"^/api/notes/([^/]+)$")
ADMIN_TEAM_LIMITS = re.compile(r"^/api/admin/teams/([^/]+)/limits$")
ADMIN_TEAM_USAGE = re.compile(r"^/api/admin/teams/([^/]+)/usage$")


# --------------------------------------------------------------------------- helpers

def _log_ai_call(conn, *, request_id, team_id, user_id, stream: bool, status: str, prompt_tokens: int = 0,
                 completion_tokens: int = 0, cost: float = 0.0, latency_ms: int = 0) -> None:
    try:
        conn.execute(
            "INSERT INTO ai_calls (ts, request_id, team_id, user_id, model, mode, stream, status, prompt_tokens, "
            "completion_tokens, cost_usd, latency_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (db.now_iso(), request_id, team_id, user_id, mock_ai.MODEL, mock_ai.AI_MODE, 1 if stream else 0,
             status, prompt_tokens, completion_tokens, float(cost), int(latency_ms)),
        )
    except Exception:
        traceback.print_exc()


def _validate_ai_body(body: dict):
    prompt = req_str(body, "prompt", min_len=1, max_len=4000)
    max_tokens = opt_int(body, "max_tokens", default=120, min_value=16, max_value=mock_ai.MAX_OUTPUT_TOKENS)
    simulate = opt_str(body, "simulate", max_len=10, default="ok")
    if simulate not in ("ok", "error", "timeout", "slow"):
        raise ApiError(400, "VALIDATION", "'simulate' must be one of ok|error|timeout|slow.", field="simulate")
    return prompt, max_tokens, simulate


def _require_admin(headers: dict) -> None:
    if not settings.ADMIN_API_KEY:
        raise ApiError(403, "ADMIN_DISABLED", "Admin API is disabled (ADMIN_API_KEY is not configured).")
    key = headers.get("x-admin-key") or ""
    if not hmac.compare_digest(key.encode("utf-8"), settings.ADMIN_API_KEY.encode("utf-8")):
        raise ApiError(401, "ADMIN_AUTH_REQUIRED", "A valid X-Admin-Key header is required.")


def _config_payload() -> dict:
    return {
        "ai_mode": mock_ai.AI_MODE,
        "mock": True,
        "model": mock_ai.MODEL,
        "ai_key_server_side": True,
        "ai_key_in_responses": False,
        "ai_key_configured": mock_ai.PROVIDER_KEY_FROM_ENV,
        "max_body_bytes": settings.MAX_BODY_BYTES,
        "defaults": {
            "daily_requests": settings.DEFAULT_DAILY_REQUESTS,
            "monthly_tokens": settings.DEFAULT_MONTHLY_TOKENS,
            "monthly_spend_cap_usd": settings.DEFAULT_MONTHLY_SPEND_CAP_USD,
            "max_concurrent_requests": settings.DEFAULT_MAX_CONCURRENT_REQUESTS,
        },
        "mock_pricing_usd_per_1k": {"input": mock_ai.PRICE_INPUT_PER_1K, "output": mock_ai.PRICE_OUTPUT_PER_1K},
    }


# --------------------------------------------------------------------------- AI chat (non-streaming)

def handle_ai_chat(conn, actor: dict, body: dict):
    team_id = tenant.require_team(actor)
    prompt, max_tokens, simulate = _validate_ai_body(body)
    # Reserve the worst-case token/cost estimate atomically BEFORE calling the
    # provider; a request that would cross a monthly limit is rejected with 429
    # and never reaches mock_ai.complete() (actual usage stays 0).
    estimate = quota.estimate_request(prompt, max_tokens)
    slot = quota.reserve(conn, team_id, estimated_tokens=estimate["estimated_tokens"],
                         estimated_cost_usd=estimate["estimated_cost_usd"])
    request_id = "req_" + secrets.token_hex(8)
    started = time.time()
    try:
        res = mock_ai.complete(prompt, max_tokens=max_tokens, simulate=simulate)
    except mock_ai.ProviderError as exc:
        quota.release(conn, team_id, slot["slot_id"], slot["day"], slot["month"])
        _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"], stream=False,
                     status="provider_error", latency_ms=(time.time() - started) * 1000)
        raise ApiError(502, "AI_PROVIDER_ERROR", exc.message, request_id=request_id)
    except mock_ai.ProviderTimeout as exc:
        quota.release(conn, team_id, slot["slot_id"], slot["day"], slot["month"])
        _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"], stream=False,
                     status="timeout", latency_ms=(time.time() - started) * 1000)
        raise ApiError(504, "AI_TIMEOUT", exc.message, request_id=request_id)
    except Exception:
        quota.release(conn, team_id, slot["slot_id"], slot["day"], slot["month"])
        _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"], stream=False,
                     status="server_error", latency_ms=(time.time() - started) * 1000)
        raise

    quota.charge(conn, team_id, slot["slot_id"], actor["user"]["id"], day=slot["day"], month=slot["month"],
                 endpoint="/api/ai/chat", model=res["model"], prompt_tokens=res["prompt_tokens"],
                 completion_tokens=res["completion_tokens"], cost_usd=res["cost_usd"], request_id=request_id,
                 reserved_tokens=slot["reserved_tokens"], reserved_cost_usd=slot["reserved_cost_usd"])
    _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"], stream=False,
                 status="ok", prompt_tokens=res["prompt_tokens"], completion_tokens=res["completion_tokens"],
                 cost=res["cost_usd"], latency_ms=(time.time() - started) * 1000)

    payload = {
        "request_id": request_id,
        "reply": res["reply"],
        "mode": "mock",
        "mock": True,
        "mock_notice": "MOCK AI response generated locally - no external or paid AI API was called.",
        "model": res["model"],
        "usage": {
            "prompt_tokens": res["prompt_tokens"],
            "completion_tokens": res["completion_tokens"],
            "total_tokens": res["prompt_tokens"] + res["completion_tokens"],
            "cost_usd": res["cost_usd"],
        },
        "quota": quota.summary(conn, team_id),
    }
    return 200, payload, {"X-Request-Id": request_id}


# --------------------------------------------------------------------------- admin routes

def _route_admin(conn, method: str, path: str, query: dict, body: dict):
    if method == "GET" and path == "/api/admin/teams":
        rows = conn.execute(
            "SELECT t.id, t.name, t.created_at, t.join_code_status, t.join_locked, "
            "(SELECT COUNT(*) FROM team_members m WHERE m.team_id = t.id) AS member_count "
            "FROM teams t ORDER BY t.id ASC"
        ).fetchall()
        return 200, {"teams": [dict(r) for r in rows]}, {}

    match = ADMIN_TEAM_LIMITS.match(path)
    if match and method == "PATCH":
        team_id = parse_path_id(match.group(1), "team_id")
        if teams.get_team(conn, team_id) is None:
            raise ApiError(404, "NOT_FOUND", "Team not found.")
        daily = opt_int(body, "daily_requests", min_value=1, max_value=1_000_000)
        tokens = opt_int(body, "monthly_tokens", min_value=1, max_value=1_000_000_000)
        cap = opt_number(body, "monthly_spend_cap_usd", min_value=0, max_value=1_000_000)
        conc = opt_int(body, "max_concurrent_requests", min_value=1, max_value=1000)
        if daily is None and tokens is None and cap is None and conc is None:
            raise ApiError(400, "VALIDATION",
                           "Provide at least one of daily_requests, monthly_tokens, "
                           "monthly_spend_cap_usd, max_concurrent_requests.")
        limits = quota.set_limits(conn, team_id, daily_requests=daily, monthly_tokens=tokens,
                                  monthly_spend_cap_usd=cap, max_concurrent_requests=conc)
        return 200, {"limits": limits}, {}

    match = ADMIN_TEAM_USAGE.match(path)
    if match and method == "GET":
        team_id = parse_path_id(match.group(1), "team_id")
        if teams.get_team(conn, team_id) is None:
            raise ApiError(404, "NOT_FOUND", "Team not found.")
        return 200, {"team_id": team_id, "quota": quota.summary(conn, team_id)}, {}

    if method == "GET" and path == "/api/admin/audit":
        limit = query_int(query, "limit", default=50, min_value=1, max_value=500)
        rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return 200, {"audit": [dict(r) for r in rows]}, {}

    if method == "GET" and path == "/api/admin/ai-calls":
        limit = query_int(query, "limit", default=50, min_value=1, max_value=500)
        rows = conn.execute("SELECT * FROM ai_calls ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return 200, {"ai_calls": [dict(r) for r in rows]}, {}

    raise ApiError(404, "NOT_FOUND", "Not found.")


# --------------------------------------------------------------------------- routing

def route(conn, method: str, path: str, query: dict, body: dict, headers: dict):
    # --- public config
    if method == "GET" and path == "/api/config":
        return 200, _config_payload(), {}

    # --- public auth
    if method == "POST" and path == "/api/auth/register":
        email = req_email(body)
        display_name = req_str(body, "display_name", min_len=1, max_len=60)
        password = req_str(body, "password", min_len=8, max_len=128, strip=False)
        user = auth.create_user(conn, email, display_name, password)
        tenant.audit(conn, {"user": user, "team_id": None}, "user_registered", f"user:{user['id']}")
        return 201, {"user": user}, {}

    if method == "POST" and path == "/api/auth/login":
        email = req_str(body, "email", min_len=3, max_len=254).lower()
        password = req_str(body, "password", min_len=1, max_len=128, strip=False)
        result = auth.login(conn, email, password)
        tenant.audit(conn, {"user": result["user"], "team_id": result["team"]["id"] if result["team"] else None},
                     "login_ok", f"user:{result['user']['id']}")
        return 200, result, {}

    # Admin API is authenticated with X-Admin-Key (not a user token).
    if path.startswith("/api/admin/"):
        _require_admin(headers)
        return _route_admin(conn, method, path, query, body)

    # Everything below requires a valid Bearer token (how it is presented is
    # checked before authenticate() so a non-Bearer scheme is a clean 401).
    token = None
    authz = headers.get("authorization") or ""
    if authz.lower().startswith("bearer "):
        token = authz[7:].strip()
    elif authz:
        raise ApiError(401, "UNAUTHENTICATED", "Authorization header must use the Bearer scheme.")

    actor = auth.authenticate(conn, token)

    if method == "POST" and path == "/api/auth/logout":
        auth.logout(conn, actor)
        return 200, {"ok": True}, {}

    if method == "GET" and path in ("/api/me", "/api/auth/me"):
        out = {"user": actor["user"], "team_id": actor["team_id"], "team_role": actor["team_role"]}
        if actor["team_id"] is not None:
            out["team"] = teams.team_detail(conn, actor)
            out["quota"] = quota.summary(conn, actor["team_id"])
        return 200, out, {}

    # --- teams
    if method == "POST" and path == "/api/teams":
        name = req_str(body, "name", min_len=1, max_len=80)
        result = teams.create_team(conn, actor, name)
        tenant.audit(conn, actor, "team_created", f"team:{result['team']['id']}", team_id=result["team"]["id"])
        return 201, result, {}

    if method == "GET" and path == "/api/teams/me":
        return 200, {"team": teams.team_detail(conn, actor)}, {}

    if method == "POST" and path == "/api/teams/join":
        code = req_str(body, "code", min_len=1, max_len=32)
        result = teams.join_team(conn, actor, code)
        tenant.audit(conn, actor, "team_joined", f"team:{result['team']['id']}", team_id=result["team"]["id"])
        return 200, result, {}

    if method == "POST" and path == "/api/teams/join-code/rotate":
        secs = opt_int(body, "expires_in_seconds", default=None, min_value=1,
                       max_value=settings.JOIN_CODE_MAX_TTL_SECONDS)
        result = teams.rotate_join_code(conn, actor, secs)
        tenant.audit(conn, actor, "join_code_rotated", f"expires_in:{secs}")
        return 200, result, {}

    if method == "PATCH" and path == "/api/teams/join-code":
        status = req_str(body, "status", min_len=1, max_len=20)
        result = teams.set_join_code_status(conn, actor, status)
        tenant.audit(conn, actor, "join_code_status_changed", f"status:{status}")
        return 200, result, {}

    if method == "PATCH" and path == "/api/teams/join-lock":
        locked = req_bool(body, "locked")
        result = teams.set_join_lock(conn, actor, locked)
        tenant.audit(conn, actor, "join_lock_changed", f"locked:{locked}")
        return 200, result, {}

    # --- notes (tenant-scoped through tenant.py)
    if path == "/api/notes":
        if method == "GET":
            q = query_one(query, "q")
            if q is not None and len(q) > 100:
                raise ApiError(400, "VALIDATION", "Query 'q' exceeds 100 characters.", field="q")
            limit = query_int(query, "limit", default=100, min_value=1, max_value=200)
            search = q.strip() if q is not None and q.strip() else None
            return 200, {"notes": tenant.list_notes(conn, actor, q=search, limit=limit)}, {}
        if method == "POST":
            title = req_str(body, "title", min_len=1, max_len=200)
            note_body = opt_str(body, "body", max_len=20000, default="", allow_empty=True)
            note = tenant.create_note(conn, actor, title, note_body)
            tenant.audit(conn, actor, "note_created", f"note:{note['id']}")
            return 201, {"note": note}, {}
        raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")

    match = NOTE_PATH.match(path)
    if match:
        note_id = parse_path_id(match.group(1), "note_id")
        if method == "GET":
            return 200, {"note": tenant.serialize_note(tenant.get_note(conn, actor, note_id))}, {}
        if method == "PATCH":
            title = opt_str(body, "title", max_len=200)
            note_body = opt_str(body, "body", max_len=20000, allow_empty=True)
            if title is None and note_body is None:
                raise ApiError(400, "VALIDATION", "Provide 'title' and/or 'body' to update.", field="title")
            return 200, {"note": tenant.update_note(conn, actor, note_id, title=title, body=note_body)}, {}
        if method == "DELETE":
            return 200, tenant.delete_note(conn, actor, note_id), {}
        raise ApiError(405, "METHOD_NOT_ALLOWED", "Method not allowed.")

    # --- AI proxy
    if method == "POST" and path == "/api/ai/chat":
        return handle_ai_chat(conn, actor, body)

    if method == "POST" and path == "/api/ai/chat/stream":
        raise ApiError(400, "USE_SSE_PATH", "This path streams SSE and is handled before routing.")

    # --- usage
    if method == "GET" and path == "/api/usage":
        team_id = tenant.require_team(actor)
        return 200, {"quota": quota.summary(conn, team_id)}, {}

    raise ApiError(404, "NOT_FOUND", "Not found.")


# --------------------------------------------------------------------------- HTTP layer

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MultiTenantAIProxyStarter/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # concise request log to stderr
        sys.stderr.write("[%s] %s - %s\n" % (time.strftime("%H:%M:%S"), self.address_string(), fmt % args))
        sys.stderr.flush()

    def _security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

    def _json(self, status: int, obj: dict, extra_headers: dict | None = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._security_headers()
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        try:
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, OSError):
            self.close_connection = True

    def _read_json(self, allow_empty: bool = False) -> dict:
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raw = b""
        else:
            try:
                length = int(length_header)
            except ValueError:
                self.close_connection = True
                raise ApiError(400, "INVALID_CONTENT_LENGTH", "Invalid Content-Length header.")
            if length < 0:
                self.close_connection = True
                raise ApiError(400, "INVALID_CONTENT_LENGTH", "Invalid Content-Length header.")
            if length > settings.MAX_BODY_BYTES:
                remaining = min(length, settings.MAX_DISCARD_BYTES)
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                if length > settings.MAX_DISCARD_BYTES:
                    self.close_connection = True
                raise ApiError(413, "PAYLOAD_TOO_LARGE",
                               f"Request body exceeds the {settings.MAX_BODY_BYTES}-byte limit.",
                               max_body_bytes=settings.MAX_BODY_BYTES)
            raw = self.rfile.read(length) if length else b""
        if not raw.strip():
            if allow_empty:
                return {}
            raise ApiError(400, "EMPTY_BODY", "A JSON request body is required.")
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError(400, "INVALID_JSON", "Body must be valid UTF-8 JSON.")
        if not isinstance(obj, dict):
            raise ApiError(400, "INVALID_JSON", "Body must be a JSON object.")
        return obj

    def _healthz(self) -> None:
        ok, detail = True, "ok"
        try:
            conn = db.connect()
            conn.execute("SELECT 1").fetchone()
            conn.close()
        except Exception as exc:  # pragma: no cover
            ok, detail = False, str(exc)
        self._json(200 if ok else 503, {
            "ok": ok, "db": detail, "ai_mode": mock_ai.AI_MODE, "mock": True,
            "ai_key_configured": mock_ai.PROVIDER_KEY_FROM_ENV,
        })

    # --- request entry points
    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_DELETE(self):
        self._handle("DELETE")

    def do_PUT(self):
        self._json(405, {"error": {"code": "METHOD_NOT_ALLOWED", "message": "Method not allowed."}})

    def _handle(self, method: str):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        headers = {k.lower(): v for k, v in self.headers.items()}

        try:
            if method == "GET" and path == "/healthz":
                return self._healthz()
            if not path.startswith("/api/"):
                raise ApiError(404, "NOT_FOUND", "Not found.")
            if method == "GET" and path == "/api/config":
                status, payload, extra = route(None, method, path, query, {}, headers)
                return self._json(status, payload, extra)

            body = {}
            if method in ("POST", "PATCH", "DELETE"):
                body = self._read_json(allow_empty=(method == "DELETE"))

            if method == "POST" and path == "/api/ai/chat/stream":
                return self._handle_ai_stream(headers, body)

            conn = db.connect()
            try:
                status, payload, extra = route(conn, method, path, query, body, headers)
            finally:
                conn.close()
            self._json(status, payload, extra)
        except ApiError as exc:
            self._json(exc.status, exc.to_dict())
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            traceback.print_exc()
            try:
                self._json(500, {"error": {"code": "INTERNAL_ERROR", "message": "Unexpected server error."}})
            except Exception:
                pass

    # --- SSE streaming endpoint
    def _sse_try(self, event: str, data: dict) -> bool:
        chunk = f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode("utf-8")
        try:
            self.wfile.write(chunk)
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError):
            return False

    def _handle_ai_stream(self, headers: dict, body: dict):
        conn = db.connect()
        actor = None
        team_id = None
        slot = None
        try:
            authz = headers.get("authorization") or ""
            if not authz.lower().startswith("bearer "):
                raise ApiError(401, "UNAUTHENTICATED", "Authentication required.")
            actor = auth.authenticate(conn, authz[7:].strip())
            team_id = tenant.require_team(actor)
            prompt, max_tokens, simulate = _validate_ai_body(body)
            estimate = quota.estimate_request(prompt, max_tokens)
            slot = quota.reserve(conn, team_id, estimated_tokens=estimate["estimated_tokens"],
                                 estimated_cost_usd=estimate["estimated_cost_usd"])
        except ApiError as exc:
            conn.close()
            self._json(exc.status, exc.to_dict())
            return

        request_id = "req_" + secrets.token_hex(8)
        started = time.time()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Request-Id", request_id)
        self.end_headers()
        self.close_connection = True

        status = "ok"
        completion_text = ""
        try:
            if not self._sse_try("meta", {"request_id": request_id, "mode": mock_ai.AI_MODE, "mock": True,
                                           "model": mock_ai.MODEL, "requested_max_tokens": max_tokens}):
                status = "client_disconnected"
            else:
                for chunk in mock_ai.stream_chunks(prompt, max_tokens=max_tokens, simulate=simulate):
                    if not self._sse_try("delta", {"text": chunk}):
                        status = "client_disconnected"
                        break
                    completion_text += chunk
        except mock_ai.ProviderError as exc:
            status = "provider_error"
            self._sse_try("error", {"code": exc.code, "message": exc.message, "request_id": request_id})
        except mock_ai.ProviderTimeout as exc:
            status = "timeout"
            self._sse_try("error", {"code": exc.code, "message": exc.message, "request_id": request_id})
        except Exception:
            traceback.print_exc()
            status = "server_error"
            self._sse_try("error", {"code": "INTERNAL_ERROR", "message": "Unexpected server error.",
                                    "request_id": request_id})

        prompt_tokens = mock_ai.estimate_tokens(prompt)
        completion_tokens = mock_ai.estimate_tokens(completion_text) if completion_text else 0
        cost = mock_ai.cost_usd(prompt_tokens, completion_tokens)
        latency_ms = int((time.time() - started) * 1000)

        try:
            if status in ("provider_error", "timeout", "server_error"):
                # No usage was produced: give the request counter and the whole
                # token/cost reservation back.
                quota.release(conn, team_id, slot["slot_id"], slot["day"], slot["month"])
                _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"],
                             stream=True, status=status, latency_ms=latency_ms)
            elif status == "client_disconnected":
                # The client went away mid-stream: return the entire token/cost
                # reservation (charged 0) while still counting the request once.
                quota.charge(conn, team_id, slot["slot_id"], actor["user"]["id"], day=slot["day"],
                             month=slot["month"], endpoint="/api/ai/chat/stream", model=mock_ai.MODEL,
                             prompt_tokens=0, completion_tokens=0, cost_usd=0.0, request_id=request_id,
                             status="client_disconnected", reserved_tokens=slot["reserved_tokens"],
                             reserved_cost_usd=slot["reserved_cost_usd"])
                _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"],
                             stream=True, status="client_disconnected", prompt_tokens=prompt_tokens,
                             completion_tokens=completion_tokens, cost=0.0, latency_ms=latency_ms)
            else:
                quota.charge(conn, team_id, slot["slot_id"], actor["user"]["id"], day=slot["day"],
                             month=slot["month"], endpoint="/api/ai/chat/stream", model=mock_ai.MODEL,
                             prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
                             cost_usd=cost, request_id=request_id, status=status,
                             reserved_tokens=slot["reserved_tokens"],
                             reserved_cost_usd=slot["reserved_cost_usd"])
                _log_ai_call(conn, request_id=request_id, team_id=team_id, user_id=actor["user"]["id"],
                             stream=True, status=status, prompt_tokens=prompt_tokens,
                             completion_tokens=completion_tokens, cost=cost, latency_ms=latency_ms)
                summary = quota.summary(conn, team_id)
                self._sse_try("usage", {"prompt_tokens": prompt_tokens,
                                        "completion_tokens": completion_tokens,
                                        "total_tokens": prompt_tokens + completion_tokens,
                                        "cost_usd": cost, "quota": summary})
                self._sse_try("done", {"finish_reason": "stop", "request_id": request_id})
        except Exception:
            traceback.print_exc()
        finally:
            conn.close()


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256


def main():
    db.init_db()
    httpd = Server((settings.HOST, settings.PORT), Handler)
    actual_port = httpd.server_address[1]

    def _stop(signum, frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    print(f"READY port={actual_port} host={settings.HOST} pid={os.getpid()} "
          f"ai_mode={mock_ai.AI_MODE} db={settings.DB_PATH}", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.2)
    finally:
        httpd.server_close()
        print("STOPPED", flush=True)


if __name__ == "__main__":
    main()
