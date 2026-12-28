# Multi-tenant AI API Proxy Backend Starter

A small, runnable reference backend for the security work an AI product needs
early: **tenant isolation**, **per-team quotas** (daily requests, monthly
tokens, monthly spend cap, concurrent requests), **server-side API keys**,
**validated input with parameterised SQL**, **SSE streaming**, and an
**automated test suite** that proves each property.

**English** · [한국어](#한국어)

> **Status:** local reference starter. The AI provider is a deterministic
> **MOCK** adapter — it runs with no API key and makes no external or paid AI
> call. Python 3.12 standard library + SQLite; nothing to install.

---

## English

### What is inside

| Area | What it does |
|---|---|
| Auth | Register / login / logout, PBKDF2-SHA256 password hashes, opaque bearer tokens stored as SHA-256, expiry; sign-in failures (wrong password **and** unregistered email) return byte-identical responses and an identical lockout (5 fails -> 423 `ACCOUNT_LOCKED`); the lockout guard update (read, expiry check, increment, `locked_until`) is one `BEGIN IMMEDIATE` transaction, so a concurrent burst of failures is counted exactly once and the lock is never lost |
| Teams | Create team, hashed join code (rotate / expire / disable), team join lock, per-user join failure lockout, owner-only management |
| Tenant isolation (RLS model) | Every tenant row carries `team_id`; `team_id` comes only from the session; cross-team by-id access -> **403 `RLS_DENIED`** + audit entry; list/search always filtered |
| AI proxy | `POST /api/ai/chat` (JSON) and `POST /api/ai/chat/stream` (SSE: `meta`, `delta`, `usage`, `done` / `error`); server-side provider key from `AI_PROVIDER_API_KEY` never returned; fault injection (`simulate`: `ok\|error\|timeout\|slow`) for tests |
| Quotas | Per-team **daily requests**, **monthly tokens**, **monthly spend cap**, **max concurrent requests**; each request atomically **pre-reserves its worst-case estimate** (prompt tokens + max output tokens and their price) before the provider is called, settles the actual usage afterwards and releases the rest; 429 `QUOTA_EXCEEDED` with `scope`, `limit`, `used`, `reserved`, `requested`, `reset_at` |
| Input validation | Type/length/range checks everywhere; path ids must be digits; LIKE wildcards escaped; JSON body limit (64 KiB); parameter-bound SQL only |
| Admin API | `X-Admin-Key` (env `ADMIN_API_KEY`; disabled when unset): teams, per-team limits, usage, audit log, AI call log |
| Tests | 79 `unittest` tests, standard library only: auth (incl. account-enumeration parity and concurrent lockout), teams, tenant isolation, quota pre-reservation (tokens + cost, bursts, SSE), SQLi, SSE, persistence, secret handling |
| CI | GitHub Actions: secret/PII pattern scan + full test suite on every push / PR |
| PostgreSQL reference | `db/postgres_schema.sql` (tables + atomic quota functions) and `db/rls_policies.sql` (deny-by-default RLS) — reference only, not executed here |

### Requirements

- Python **3.12+** (tested on 3.12)
- No third-party packages. SQLite is part of the standard library.
- Optional: `curl` for the walkthrough below.

### Quick start

```bash
# 1. Start the server (mock AI, no API key needed). Data goes to data/app.db
python3 server/app.py
# READY port=8080 host=127.0.0.1 pid=... ai_mode=mock db=.../data/app.db

# 2. In a second shell — health and public config
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/api/config

# 3. Register and log in
curl -s -X POST http://127.0.0.1:8080/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.com","display_name":"Demo","password":"demo-password-123"}'

TOKEN=$(curl -s -X POST http://127.0.0.1:8080/api/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.com","password":"demo-password-123"}' \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

# 4. Create a team (you become owner; the join code is shown once)
curl -s -X POST http://127.0.0.1:8080/api/teams \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Demo Team"}'

# 5. Tenant-scoped notes
curl -s -X POST http://127.0.0.1:8080/api/notes \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"title":"First note","body":"only my team can read this"}'
curl -s http://127.0.0.1:8080/api/notes -H "Authorization: Bearer $TOKEN"

# 6. Mock AI call (JSON) and usage
curl -s -X POST http://127.0.0.1:8080/api/ai/chat \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"prompt":"How should a team budget AI tokens?"}'
curl -s http://127.0.0.1:8080/api/usage -H "Authorization: Bearer $TOKEN"

# 7. SSE streaming
curl -N -s -X POST http://127.0.0.1:8080/api/ai/chat/stream \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"prompt":"Stream me a short plan"}'
```

Stop the server with `Ctrl+C`. Delete `data/` to reset state.

#### Admin API

Start the server with an operator key (`ADMIN_API_KEY`). Without it the admin
endpoints answer 403 `ADMIN_DISABLED`.

```bash
ADMIN_API_KEY=change-me-in-production python3 server/app.py

curl -s http://127.0.0.1:8080/api/admin/teams -H "X-Admin-Key: change-me-in-production"

curl -s -X PATCH http://127.0.0.1:8080/api/admin/teams/1/limits \
  -H "X-Admin-Key: change-me-in-production" -H 'Content-Type: application/json' \
  -d '{"daily_requests":20,"monthly_tokens":50000,"monthly_spend_cap_usd":1.0,"max_concurrent_requests":2}'

curl -s http://127.0.0.1:8080/api/admin/teams/1/usage -H "X-Admin-Key: change-me-in-production"
curl -s http://127.0.0.1:8080/api/admin/audit -H "X-Admin-Key: change-me-in-production"
curl -s http://127.0.0.1:8080/api/admin/ai-calls -H "X-Admin-Key: change-me-in-production"
```

### Run the tests

```bash
python3 -m unittest discover -s tests -v      # 79 tests, no dependencies
python3 scripts/check_no_secrets.py           # secret / personal-contact pattern scan
```

| Test file | What it proves |
|---|---|
| `tests/test_auth.py` | register / login / logout, lockout, expiry, privilege fields ignored |
| `tests/test_login_enumeration.py` | wrong password (registered) and unregistered email produce byte-identical 401 bodies and the same 423 lockout; dummy PBKDF2 runs for unknown emails |
| `tests/test_login_lockout_concurrency.py` | simultaneous failed logins (5 / 12 / 25) count each failure exactly once (`attempts_remaining` 4,3,2,1), lock the account, refuse the correct password with 423 while locked, never reset or increment a locked guard, and lock an unregistered email identically; an expired lock restarts the count |
| `tests/test_teams.py` | create, join by code, rotate / disable / expire, join lock, owner-only management |
| `tests/test_tenant_isolation.py` | list/search scoping, cross-team 403 with no data, ignored body `team_id`, audit log |
| `tests/test_quota.py` | daily / monthly tokens / spend cap / concurrency 429, release on provider error & timeout |
| `tests/test_quota_reservation.py` | worst-case token/cost pre-reservation blocks before the provider call (limit 60 / cap $0.00001 -> 429 with zero usage), burst atomicity for tokens and cost, estimate-vs-actual settlement, SSE parity, disconnect/error release, overshoot audit, old-DB migration |
| `tests/test_quota_concurrency.py` | atomic reservation: 25 concurrent vs limit 5 -> exactly 5 OK; 8 concurrent vs limit 3 -> exactly 3 OK |
| `tests/test_sql_injection.py` | id path rejection, parameter-bound search, escaped LIKE wildcards, malformed / oversized bodies |
| `tests/test_sse.py` | event sequence, parity with non-streaming reply, error / timeout events, client disconnect |
| `tests/test_persistence.py` | notes, tokens, quota usage, join code and AI call log survive a server restart |
| `tests/test_secret_handling.py` | provider key never appears in any response; security headers; no secret echo |

### Configuration (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8080` | bind address (`PORT=0` picks a free port and prints it in the READY line) |
| `DB_PATH` | `data/app.db` | SQLite file |
| `ADMIN_API_KEY` | *(unset = admin API disabled)* | required in `X-Admin-Key` for `/api/admin/*` |
| `AI_PROVIDER_API_KEY` | *(unset)* | provider key, read server-side only; never returned |
| `AI_MODE` | `mock` | any value other than `mock` refuses to start (no paid calls) |
| `SESSION_TTL_SECONDS` | `86400` | bearer token lifetime |
| `LOGIN_MAX_FAILS` / `LOGIN_LOCK_SECONDS` | `5` / `300` | login lockout |
| `JOIN_MAX_FAILS` / `JOIN_LOCK_SECONDS` | `5` / `300` | join-code attempt lockout |
| `JOIN_CODE_MAX_TTL_SECONDS` | `86400` | upper bound for `expires_in_seconds` on rotate |
| `DEFAULT_DAILY_REQUESTS` | `50` | default per-team daily requests |
| `DEFAULT_MONTHLY_TOKENS` | `200000` | default per-team monthly tokens |
| `DEFAULT_MONTHLY_SPEND_CAP_USD` | `5.0` | default per-team monthly spend cap (mock USD) |
| `DEFAULT_MAX_CONCURRENT_REQUESTS` | `4` | default per-team in-flight limit |
| `INFLIGHT_TTL_SECONDS` | `120` | stale in-flight slots are reclaimed after this |
| `MAX_BODY_BYTES` | `65536` | request body limit (413 above it) |
| `MOCK_AI_MODEL` | `mock-ai-v1` | model name shown in responses |
| `MOCK_AI_CHUNK_DELAY_MS` | `10` | delay between SSE chunks |
| `MOCK_AI_SLOW_CHUNK_DELAY_MS` | `150` | delay for `simulate=slow` streams |
| `MOCK_AI_SLOW_RESPONSE_MS` | `1500` | delay for `simulate=slow` non-stream calls |
| `AI_PROVIDER_TIMEOUT_SECONDS` | `10` | simulated provider timeout |
| `MOCK_PRICE_INPUT_PER_1K` / `MOCK_PRICE_OUTPUT_PER_1K` | `0.0005` / `0.0015` | mock USD pricing per 1K tokens |
| `MOCK_MAX_OUTPUT_TOKENS` | `256` | upper bound for `max_tokens` |
| `MOCK_SIMULATION_ENABLED` | `1` | set `0` to disable fault injection |

### API summary

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/healthz` | — | liveness + DB check |
| GET | `/api/config` | — | public config (mock mode, limits defaults; never keys) |
| POST | `/api/auth/register` | — | create account |
| POST | `/api/auth/login` | — | get bearer token |
| POST | `/api/auth/logout` | Bearer | revoke current token |
| GET | `/api/me` | Bearer | account, team, quota summary |
| POST | `/api/teams` | Bearer | create a team (owner) |
| GET | `/api/teams/me` | Bearer | current team detail |
| POST | `/api/teams/join` | Bearer | join a team with a join code |
| POST | `/api/teams/join-code/rotate` | Bearer (owner) | rotate join code, optional `expires_in_seconds` |
| PATCH | `/api/teams/join-code` | Bearer (owner) | `active` / `disabled` |
| PATCH | `/api/teams/join-lock` | Bearer (owner) | open / close joining |
| GET | `/api/notes` | Bearer | list / search (`q`, `limit`) own team's notes |
| POST | `/api/notes` | Bearer | create note in own team |
| GET / PATCH / DELETE | `/api/notes/{id}` | Bearer | read / update / delete (other team -> 403) |
| POST | `/api/ai/chat` | Bearer | mock AI completion through the quota gate |
| POST | `/api/ai/chat/stream` | Bearer | same, as Server-Sent Events |
| GET | `/api/usage` | Bearer | own team quota summary |
| GET / PATCH | `/api/admin/teams`, `/api/admin/teams/{id}/limits`, `/api/admin/teams/{id}/usage` | `X-Admin-Key` | operator tools |
| GET | `/api/admin/audit`, `/api/admin/ai-calls` | `X-Admin-Key` | audit log, AI call log |

Error bodies have the shape `{"error": {"code": "...", "message": "...", ...}}`.

### Security & access control

- **Tenant isolation** — `server/tenant.py` is the single place tenant-owned
  rows are read or written. `team_id` comes from the authenticated session only;
  list/search SQL always carries `WHERE team_id = ?`; by-id access to a row of
  another team returns `403 RLS_DENIED` (empty of row data) and appends an
  `rls_denied` entry to `audit_log`. `db/rls_policies.sql` is the PostgreSQL
  equivalent (deny by default).
- **Quotas** — `server/quota.py` estimates the worst case for each request
  (`estimate_tokens(prompt) + max_tokens` and its price), then `quota.reserve`
  atomically checks `used + reserved + estimate <= limit` (tokens and spend,
  plus daily request and concurrency limits) inside one `BEGIN IMMEDIATE`
  transaction and stores the estimate on the in-flight row. A request that
  would cross a limit gets 429 `QUOTA_EXCEEDED` **before** the provider is
  called, so nothing is consumed. `quota.charge` records only the actual usage
  (the rest of the reservation is returned); provider errors / timeouts give the
  request and the whole reservation back; a client disconnect returns the whole
  token/cost reservation. If a provider ever reports more than reserved, the
  real usage is still recorded and an audit row `quota_overshoot` is written.
  Bursts cannot overshoot (`tests/test_quota_concurrency.py`,
  `tests/test_quota_reservation.py`).
- **Sign-in enumeration** — wrong password on a registered email and an
  unregistered email return the same 401 `INVALID_CREDENTIALS` body (same keys,
  same bytes), run the same PBKDF2 work (a dummy hash is verified for unknown
  emails) and share one lockout table (`login_guard`, keyed by a SHA-256 digest
  of the e-mail) so both lock with the same 423 `ACCOUNT_LOCKED` body after 5
  attempts (`tests/test_login_enumeration.py`).
- **Concurrent sign-in failures** — the `login_guard` read, lock-expiry check,
  failure increment and `locked_until` write run in one process lock +
  `BEGIN IMMEDIATE` transaction (`INSERT ... ON CONFLICT(email_key) DO UPDATE`),
  committed the moment the threshold is reached. Simultaneous failures cannot
  lose an increment or overwrite the lock, and while a key is locked a correct
  password is still refused with 423 `ACCOUNT_LOCKED` without resetting or
  incrementing the guard. Measured against the real HTTP server: 5, 12 and 25
  simultaneous failures x 20 rounds each -> 0 lock misses, exactly 4 counted
  401s per round, the rest 423, and the correct password refused right after
  (`tests/test_login_lockout_concurrency.py`).
- **Server-side keys** — the provider key is read only inside
  `server/mock_ai.py` from `AI_PROVIDER_API_KEY`. It is not logged, not returned
  and not stored in the database. `tests/test_secret_handling.py` scans every
  response body and header for it.
- **Input handling** — all values validated in `server/util.py`; every query uses
  parameter binding; path ids must be plain integers; LIKE wildcards escaped;
  request bodies limited to 64 KiB.
- Full checklist with test references: [`docs/security-checklist.md`](docs/security-checklist.md).

### Architecture

See [`docs/architecture.md`](docs/architecture.md) for the component diagram,
request lifecycle, quota state machine and data model.

```
server/   app.py auth.py teams.py tenant.py quota.py mock_ai.py util.py db.py settings.py errors.py
tests/    support.py + 12 test modules (unittest, standard library only)
db/       postgres_schema.sql (tables + quota functions), rls_policies.sql (RLS)
scripts/  check_no_secrets.py
docs/     architecture.md, security-checklist.md
.github/  workflows/ci.yml
```

### PostgreSQL RLS reference

`db/postgres_schema.sql` mirrors the SQLite schema and adds atomic
`reserve_ai_quota` / `charge_ai_usage` / `release_ai_reservation` functions
and the atomic login-guard pair `record_login_failure` / `clear_login_guard`.
`db/rls_policies.sql` enables RLS on every table and defines deny-by-default
policies driven by `app.current_team_id()` / `app.current_user_id()`
(`SET LOCAL app.team_id = '...'` per transaction). **These SQL files are
reference DDL only — they have not been executed against a live PostgreSQL
server in this repository.** Run them in your own database and perform the
sanity checks noted at the bottom of `rls_policies.sql` before relying on them.

### Development transparency

This repository was written by its owner (GitHub
[`@dls0091-ux`](https://github.com/dls0091-ux)) with **AI-assisted development**.
Every behavioural claim in this README maps to code in this repository and to an
automated test that runs in CI. There are no invented clients, customers,
metrics or credentials in it, and it has not been used in production or by real
customers.

### Verification status — what is and is not verified

**Verified by automated tests in this repository (locally and in GitHub Actions CI):**

- the 79 `unittest` tests listed above against the local SQLite server
- `scripts/check_no_secrets.py` pattern scan of every committed file

**Not verified / out of scope:**

- **Real paid LLM provider integration** — no external provider is called; the
  adapter is a local deterministic mock with mock pricing. The token/cost
  estimate relies on the adapter's own `estimate_tokens` / `cost_usd`; a real
  provider's tokenizer and price table must be plugged in and re-tested.
- **Cloud deployment** — no Dockerfile, cloud manifest or TLS/ingress setup is
  included or tested.
- **Large-scale load** — SQLite plus a single Python process; no benchmark or
  load test has been run. Reservation logic is proven for one process; a
  multi-instance deployment needs the PostgreSQL functions.
- **PostgreSQL reference SQL** — `db/postgres_schema.sql` and
  `db/rls_policies.sql` have not been executed against a live PostgreSQL server.
- **Constant-time sign-in** — the uniform failure path runs the same PBKDF2
  work and returns byte-identical bodies, but no timing-distribution benchmark
  over a real network has been run.

### License

MIT — see [`LICENSE`](LICENSE).

---

## 한국어

### 개요

AI 서비스 백엔드에 초기에 꼭 필요한 보안·권한 기능을 **외부 의존성 없이
Python 3.12 표준 라이브러리 + SQLite**로 실행해 볼 수 있게 정리한 참고용
스타터입니다.

- **테넌트(팀) 격리** — 모든 테넌트 데이터 행은 `team_id`를 가지며, `team_id`는
  서버 세션에서만 가져옵니다. 다른 팀의 행을 id로 접근하면 **403 `RLS_DENIED`**
  (데이터 미반환) + 감사 로그. 목록/검색은 항상 `WHERE team_id = ?`로 필터링.
- **팀별 쿼터** — 요청을 보내기 전에 **최악 경우 예상치**(입력 토큰 추정 + 최대 출력 토큰, 그 단가)를
  원자적으로 예약(`used + reserved + estimate <= limit`)하고, 프로바이더 호출 뒤에는 실제 사용량만
  정산합니다. 한도를 넘을 요청은 프로바이더 호출 전에 **429 `QUOTA_EXCEEDED`**(사용량 0)로 차단되고,
  오류·타임아웃·클라이언트 끊김 시 예약이 반환됩니다. 프로바이더가 예약보다 많이 보고하면 실제
  사용량은 그대로 기록하고 `quota_overshoot` 감사 로그를 남깁니다.
- **로그인 계정 열거 방지** — 등록된 이메일의 틀린 비밀번호와 미등록 이메일 모두 동일한
  401 `INVALID_CREDENTIALS` 본문(동일 키·동일 바이트), 동일한 PBKDF2 연산(미등록 이메일은 더미 해시 검증),
  동일한 잠금(5회 실패 → 423 `ACCOUNT_LOCKED`)을 반환합니다.
- **동시 로그인 폭주에서도 잠금 누락 없음** — 실패 횟수 조회·잠금 만료 판정·증가·`locked_until`
  기록을 `_LOCK` + `BEGIN IMMEDIATE` 트랜잭션 하나(`INSERT ... ON CONFLICT(email_key) DO UPDATE`)로
  원자화해 한도 도달 즉시 잠금을 커밋합니다. 잠금 중에는 올바른 비밀번호도 실패 횟수를 늘리거나
  초기화하지 않고 423 `ACCOUNT_LOCKED`를 유지합니다. 실제 HTTP 서버 대상 동시 실패 5·12·25건 × 20회
  실험에서 잠금 누락 0건을 확인했습니다.
- **서버 측 API 키** — 프로바이더 키는 `AI_PROVIDER_API_KEY` 환경변수로만 읽고
  어떤 응답에도 노출하지 않습니다. 기본은 **MOCK AI**라 API 키 없이 즉시 실행됩니다.
- **입력 검증 / SQL 인젝션 방지** — 모든 필드 타입·길이·범위 검증, 전 쿼리
  파라미터 바인딩, 경로 id는 숫자만 허용, LIKE 와일드카드 이스케이프, 본문 64 KiB 제한.
- **SSE 스트리밍** — `POST /api/ai/chat/stream` (`meta` → `delta`* → `usage` → `done`,
  실패 시 `error`), 클라이언트 연결 끊김 처리 포함.
- **자동 테스트 79개** (`unittest`, 표준 라이브러리만; 기존 74개 + 동시 로그인 잠금 회귀 5개) + **GitHub Actions CI**
  (테스트 + 시크릿·개인정보 패턴 스캔).
- **PostgreSQL RLS 참고 스키마** — `db/postgres_schema.sql`, `db/rls_policies.sql`
  (참고용 DDL이며 이 저장소에서 실제 PostgreSQL 서버로 실행 검증하지는 않았습니다).

### 빠른 시작

```bash
# 1. 서버 실행 (MOCK AI, API 키 불필요, 데이터는 data/app.db)
python3 server/app.py

# 2. 테스트 (외부 패키지 0개)
python3 -m unittest discover -s tests -v

# 3. 시크릿/개인정보 패턴 스캔
python3 scripts/check_no_secrets.py
```

위 English 절의 `curl` 예시(회원가입 → 로그인 → 팀 생성 → 노트 → AI 호출 →
SSE 스트림 → 관리자 API)를 그대로 따라 하면 전체 흐름을 확인할 수 있습니다.

### 문서 안내

- [`docs/architecture.md`](docs/architecture.md) — 구성 요소, 요청 처리 흐름,
  쿼터 상태도, 데이터 모델, 실패 응답 표
- [`docs/security-checklist.md`](docs/security-checklist.md) — 보안·권한·시크릿
  점검 항목과 각 항목을 검증하는 테스트 이름
- [`db/postgres_schema.sql`](db/postgres_schema.sql), [`db/rls_policies.sql`](db/rls_policies.sql)
  — PostgreSQL 참고 스키마와 RLS 정책(거부 기본값)

### 개발 투명성

이 저장소는 작성자(GitHub [`@dls0091-ux`](https://github.com/dls0091-ux))가
**AI 보조 개발(AI-assisted development)** 을 활용해 작성했습니다. 이 문서의 모든
동작 설명은 이 저장소의 코드와 CI에서 실제로 실행되는 자동 테스트에 대응하며,
실제 고객·가짜 고객사·허위 지표·실제 자격 증명은 들어 있지 않습니다. 실서비스나
실제 고객에게 사용된 적은 없습니다.

### 검증 범위

- **검증됨 (로컬 및 GitHub Actions CI 자동 테스트):** 위 79개 테스트,
  `scripts/check_no_secrets.py` 스캔
- **미검증 / 범위 밖:**
  - 실제 유료 LLM 연동 — 외부 호출 없는 MOCK 어댑터만 있음(예상 토큰·비용은 어댑터의 추정 함수 기준)
  - 클라우드 배포 — Dockerfile·클라우드 매니페스트·TLS 구성 없음
  - 대규모 부하 — SQLite + 단일 프로세스, 벤치마크·부하 테스트 미실시
  - PostgreSQL 참고 SQL — 실제 PostgreSQL 서버에서 실행 검증하지 않음
  - 상수 시간 로그인 — 동일 PBKDF2 연산·동일 응답 본문을 확인했으며, 실제 네트워크 타이밍 분포 측정은 하지 않음

### 라이선스

MIT — [`LICENSE`](LICENSE) 참고.
