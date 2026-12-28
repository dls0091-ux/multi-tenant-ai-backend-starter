# Architecture

This starter is deliberately small: one Python process, standard library only,
SQLite on disk. Every security property that matters for a multi-tenant AI proxy
is implemented explicitly so it can be read in one sitting and verified by the
test suite.

## Components

```
                     +-------------------------------------------------------------+
   HTTP client ----->|  server/app.py                                              |
   (curl, app,       |  ThreadingHTTPServer -> Handler -> route()                  |
    browser)         |                                                             |
                     |   auth.py      sessions, PBKDF2, atomic lockout           |
                     |   teams.py     team creation, join codes, join lock         |
                     |   tenant.py    team_id scoping = local RLS model           |
                     |   quota.py     daily / monthly / spend / concurrency        |
                     |   mock_ai.py   deterministic MOCK provider (no network)     |
                     |   util.py      validation + parameter binding only          |
                     |   db.py        SQLite schema + connection helpers           |
                     +-----------------------------+-------------------------------+
                                                   |
                                           data/app.db (SQLite, WAL)

   db/postgres_schema.sql   PostgreSQL reference tables + atomic quota functions
   db/rls_policies.sql      PostgreSQL Row Level Security reference (deny by default)
```

## Request lifecycle

```
Bearer token
     |
     v
+------------------+    missing / revoked / expired     +------------------+
| auth.authenticate| ---------------------------------> | 401 JSON error   |
+------------------+                                    +------------------+
     | actor {user, team_id, team_role}
     v
+------------------+    user has no team (where needed) +------------------+
| tenant.require_  | ---------------------------------> | 403 NO_TEAM      |
| team()           |                                    +------------------+
+------------------+
     |
     v
+------------------+     invalid type / length / range   +------------------+
| util validation  | ----------------------------------> | 400 VALIDATION   |
+------------------+                                      +------------------+
     |
     v
+---------------------------------------------------------------+
| handler: notes (tenant-scoped) | AI chat | usage | admin      |
+---------------------------------------------------------------+
     |
     +--> tenant.get_note(): lookup by id, compare row.team_id
     |         with actor.team_id  -> mismatch: 403 RLS_DENIED + audit_log
     |
     +--> quota.reserve(estimated_tokens, estimated_cost_usd): one BEGIN IMMEDIATE
     |         transaction (estimate = estimate_tokens(prompt) + max_tokens):
     |         check inflight < max_concurrent_requests
     |         check daily_requests + 1 <= limit
     |         check used_tokens + reserved_tokens + estimate <= monthly_tokens
     |         check used_cost   + reserved_cost   + estimate <= monthly_spend_cap
     |         insert inflight slot holding the estimate, increment request counters
     |         -> 429 on denial (before any provider call, usage stays 0)
     |
     +--> mock_ai.complete()/stream_chunks()
     |         success          -> quota.charge()  (actual tokens/cost, delete slot,
     |                             unused reservation returned automatically)
     |         error / timeout  -> quota.release() (delete slot, decrement counters,
     |                             whole reservation returned)
     |         client disconnect-> quota.charge(0, 0, 0, status=client_disconnected)
     |                             (whole token/cost reservation returned, request counted once)
     |
     +--> SSE: event: meta -> delta* -> usage -> done   (or error)
```

## Non-streaming AI call (`POST /api/ai/chat`)

1. `auth.authenticate` resolves the Bearer token to `{user, team_id, team_role}`.
2. `tenant.require_team` rejects a user without a team (403 `NO_TEAM`).
3. `_validate_ai_body` checks `prompt` (1..4000 chars), `max_tokens` (16..256) and
   `simulate` (`ok|error|timeout|slow`, test-only fault injection).
4. `quota.estimate_request` computes the worst case for this request:
   `estimated_tokens = estimate_tokens(prompt) + max_tokens` and
   `estimated_cost_usd = cost_usd(input estimate, max_tokens)` (output cap clamped
   to `MOCK_MAX_OUTPUT_TOKENS`, 256).
5. `quota.reserve` takes the process lock and `BEGIN IMMEDIATE`, reclaims stale
   in-flight slots, sums the active reservations, checks the four limits
   (`used + reserved + estimate <= limit` for tokens and spend), inserts an
   in-flight slot holding the estimate and increments the daily/monthly request
   counters in the same transaction. A denial rolls back and raises 429
   `QUOTA_EXCEEDED` with `scope`, `limit`, `used`, `reserved`, `requested` and
   `reset_at` — the provider is never called and usage stays 0.
6. `mock_ai.complete` produces a deterministic, clearly labelled MOCK reply.
7. On provider error -> `quota.release` (slot removed, request counters given
   back, whole reservation returned) and 502 `AI_PROVIDER_ERROR`. On provider
   timeout -> same, 504 `AI_TIMEOUT`. Any unexpected error also releases.
8. On success -> `quota.charge` deletes the slot (returning the unused part of
   the reservation), records the ACTUAL prompt/completion tokens and cost in
   `usage_daily`, `usage_monthly` and `usage_ledger`. If the provider ever reports
   more than was reserved, the real usage is recorded and an audit row
   `quota_overshoot` is written.
9. `ai_calls` gets one audit row per call (status, tokens, cost, latency).
10. The response `quota` summary exposes `used`, `reserved` and `remaining` for
    monthly tokens and monthly spend (`remaining = limit - used - reserved`).

## SSE streaming (`POST /api/ai/chat/stream`)

* Authentication, team check, validation, `quota.estimate_request` and
  `quota.reserve` happen **before** the `200 text/event-stream` response is
  committed, so a 401/403/400/429 is a plain JSON error just like the
  non-streaming endpoint. The same worst-case estimate is reserved and settled.
* Events:
  * `meta`  `{request_id, mode:"mock", mock:true, model, requested_max_tokens}`
  * `delta` `{text}` (repeated)
  * `usage` `{prompt_tokens, completion_tokens, total_tokens, cost_usd, quota}`
  * `done`  `{finish_reason:"stop", request_id}`
  * `error` `{code, message, request_id}` instead of `usage`/`done`
* A failed write to the socket marks the call `client_disconnected`: the loop
  stops, the whole token/cost reservation is returned (charged 0, the request is
  counted once), the slot is freed and the status is recorded in `ai_calls`.
* Provider errors / timeouts release the request counter and the whole
  reservation and emit an `error` event.
* On success only the actual tokens/cost are charged; the remainder of the
  reservation is returned with the slot.

## Quota reservation states

```
                  reserve(estimate)          charge(actual)
  [none] -------------------------> [inflight slot] -------------> [none]
           checks used+reserved+est      holds reserved_tokens,     only actual usage
           <= limit, inserts slot        reserved_cost_usd          is added
                                              |
                                              |  release()  (provider error / timeout / server error)
                                              +------------> [none]  (counter decremented, reservation returned)
                                              |
                                              |  charge(0,0,0, status=client_disconnected)
                                              +------------> [none]  (reservation returned, request counted once)
```

While requests are in flight, `used + reserved` is what the next `reserve()`
checks against, so concurrent requests (including SSE streams that stay
in flight for a while) can never push the team past its monthly token limit or
spend cap. In-flight rows carry `started_at`, `reserved_tokens` and
`reserved_cost_usd`; rows older than `INFLIGHT_TTL_SECONDS` (default 120 s) are
ignored in the summary and reclaimed (with their reservation) by the next
`reserve()` so a crashed process cannot permanently consume a team's limit.

## Login failure guard (`server/auth.py`)

1. Fast read: a key whose `login_guard.locked_until` is still in the future gets
   423 `ACCOUNT_LOCKED` before any PBKDF2 work (registered and unregistered
   emails alike).
2. PBKDF2 verification runs outside any lock (registered hash, or a dummy hash
   for an unknown email so timing and body bytes match).
3. On failure, `_record_login_failure` takes the process `_LOCK`, opens
   `BEGIN IMMEDIATE` and in that ONE transaction: reads the guard, checks whether
   an existing lock is active (then commits and returns 423 leaving the row
   untouched) or expired (count restarts), increments `fail_count`, and either
   writes the incremented count (with `locked_until = NULL`) or, at
   `LOGIN_MAX_FAILS`, writes `fail_count = 0, locked_until = now +
   LOGIN_LOCK_SECONDS` (`INSERT ... ON CONFLICT(email_key) DO UPDATE`). The
   result is committed before the response is sent, and the row is re-read
   inside the transaction to confirm it.
4. On success, `_complete_login` takes the same `_LOCK` + `BEGIN IMMEDIATE`,
   re-checks the guard (a lock set concurrently wins: 423, nothing reset),
   deletes the guard row, resets the legacy `users` columns and issues the token
   in the same transaction.

Because the whole read-modify-write is serialised and committed atomically, a
burst of simultaneous failures is counted exactly once each, the threshold
commits the lock immediately, and no late request can overwrite or lose it.
PostgreSQL equivalent: `record_login_failure()` / `clear_login_guard()`
(`pg_advisory_xact_lock` + `INSERT ... ON CONFLICT DO UPDATE`) in
`db/postgres_schema.sql`.

## Data model (SQLite; PostgreSQL mirror in `db/postgres_schema.sql`)

| Table | Scope | Notes |
|---|---|---|
| `users` | global | PBKDF2-SHA256 password hash + salt, lockout columns (legacy, reset on login) |
| `auth_tokens` | global | SHA-256 digest of the opaque bearer token, expiry, revoked flag |
| `teams` | global | hashed join code, status, expiry, join lock |
| `team_members` | global | `role` in (`owner`, `member`), one team per user |
| `join_guard` | per user | failed join attempts + lockout |
| `login_guard` | per email digest | SHA-256(email) -> failed sign-in count + lockout; shared by registered and unregistered emails; read/modify/write is one `BEGIN IMMEDIATE` transaction |
| `team_limits` | per team | daily requests, monthly tokens, monthly spend cap, max concurrency |
| `notes` | **tenant** | sample tenant-owned resource (full CRUD, search) |
| `usage_daily`, `usage_monthly`, `usage_ledger` | **tenant** | counters + per-call ledger |
| `inflight_requests` | **tenant** | concurrency slot + `reserved_tokens` / `reserved_cost_usd` |
| `ai_calls`, `audit_log` | global | operator audit trail (incl. `quota_overshoot`) |

Rows marked **tenant** are only ever read or written through `tenant.py` /
`quota.py` with `team_id` taken from the authenticated session.

## Failure responses

| Status | Code | When |
|---|---|---|
| 400 | `VALIDATION`, `INVALID_JSON`, `EMPTY_BODY`, `INVALID_ID`, `INVALID_JOIN_CODE` | bad input |
| 401 | `UNAUTHENTICATED`, `TOKEN_EXPIRED`, `INVALID_CREDENTIALS`, `ADMIN_AUTH_REQUIRED` | auth |
| 403 | `NO_TEAM`, `FORBIDDEN`, `RLS_DENIED`, `JOIN_CLOSED`, `ADMIN_DISABLED` | authorisation |
| 404 | `NOT_FOUND` | unknown id / path |
| 409 | `EMAIL_TAKEN`, `ALREADY_IN_TEAM` | conflict |
| 413 | `PAYLOAD_TOO_LARGE` | body above `MAX_BODY_BYTES` |
| 423 | `ACCOUNT_LOCKED`, `JOIN_LOCKED` | lockout |
| 429 | `QUOTA_EXCEEDED` | daily / monthly tokens / monthly spend (pre-reservation) / concurrency |
| 502 | `AI_PROVIDER_ERROR` | mock provider error (slot released) |
| 504 | `AI_TIMEOUT` | mock provider timeout (slot released) |

## Local starter vs. production

| Concern | Local starter (this repo) | Production mapping |
|---|---|---|
| Database | SQLite file, WAL, `BEGIN IMMEDIATE` | PostgreSQL + `reserve_ai_quota(team_id, estimated_tokens, estimated_cost_usd, ttl)` (advisory lock + one transaction) |
| Login lockout guard | `_LOCK` + `BEGIN IMMEDIATE` + `INSERT ... ON CONFLICT DO UPDATE` | `record_login_failure(email_key, max_fails, lock_seconds)` / `clear_login_guard(email_key)` (advisory xact lock + one transaction) |
| Tenant isolation | `team_id` predicate in `tenant.py` | PostgreSQL RLS (`db/rls_policies.sql`) + same predicate |
| AI provider | deterministic MOCK adapter, no network | real provider adapter reading `AI_PROVIDER_API_KEY` server-side |
| Session storage | `auth_tokens` table in SQLite | same table in PostgreSQL (hashed tokens) |
| HTTP server | `ThreadingHTTPServer` | any WSGI/ASGI server or serverless function behind TLS |
| Secrets | environment variables | secret manager / platform secret store |

The SQLite starter and the PostgreSQL reference files use the same table names,
column names and predicate so the move is mechanical.
