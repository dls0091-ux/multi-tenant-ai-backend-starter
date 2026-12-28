# Security & Access-Control Checklist

Each item names the code that implements it and the automated test(s) that
verify it. Run `python3 -m unittest discover -s tests -v` to reproduce.

## 1. Tenant isolation (RLS model)

- [x] `team_id` is derived only from the server-side session (`auth.authenticate`),
      never from a request parameter or body field — `server/tenant.py`.
      Test: `test_tenant_isolation.py::test_create_ignores_client_supplied_team_id`.
- [x] List and search queries always carry `WHERE team_id = :actor_team`.
      Tests: `test_list_is_scoped_to_the_actors_team`, `test_search_never_crosses_tenants`.
- [x] By-id read / update / delete of another team's row returns **403 `RLS_DENIED`**
      with no row data in the body, and writes an `rls_denied` audit entry.
      Tests: `test_cross_team_read_is_403_and_returns_no_data`,
      `test_cross_team_update_and_delete_are_403`,
      `test_rls_denials_are_audited_and_audit_needs_admin_key`.
- [x] Unknown id -> 404; user without a team -> 403 `NO_TEAM`.
      Tests: `test_unknown_id_is_404`, `test_user_without_team_is_blocked`.

## 2. Authentication & sessions

- [x] Passwords stored as PBKDF2-HMAC-SHA256 (120,000 iterations, random 16-byte salt);
      never returned in any response — `server/auth.py`.
      Tests: `test_auth.py::test_register_login_me_logout`,
      `test_secret_handling.py::test_responses_do_not_echo_passwords_or_admin_key`.
- [x] Opaque bearer tokens (256 bits) stored only as SHA-256 digests;
      revocable (`logout`) and expiring (`SESSION_TTL_SECONDS`).
      Tests: `test_register_login_me_logout`, `SessionExpiryTest::test_token_expires`.
- [x] Login lockout after `LOGIN_MAX_FAILS` (default 5) failures -> 423 `ACCOUNT_LOCKED`.
      Tests: `test_login_lockout_after_repeated_failures`,
      `test_login_lockout_concurrency.py::LockExpiryResetTests::test_expired_lock_restarts_the_failure_count`.
- [x] **Concurrent failed logins** — the guard read, lock-expiry decision, increment and
      `locked_until` write run in ONE process lock + `BEGIN IMMEDIATE` transaction
      (`INSERT ... ON CONFLICT(email_key) DO UPDATE`), committed the moment the threshold is
      reached. Simultaneous failures cannot lose an increment (no duplicated
      `attempts_remaining`) or overwrite the lock; while locked, a correct password is
      refused with 423 `ACCOUNT_LOCKED` without resetting or incrementing the guard; an
      expired lock restarts the count at 1. Measured against the real HTTP server before
      the fix: 5 simultaneous failures x 20 rounds -> lock missing in 11/20 rounds
      (12- and 25-request bursts duplicated `attempts_remaining` in 20/20 rounds). After
      the fix: 5 / 12 / 25 simultaneous failures x 20 rounds -> 0 lock misses, exactly 4
      counted 401s per round (4,3,2,1), the rest 423, correct password refused right after.
      Tests: `test_login_lockout_concurrency.py::
      test_five_concurrent_failures_lock_the_account`,
      `test_larger_bursts_count_once_and_lock`,
      `test_concurrent_correct_passwords_cannot_reset_or_clear_the_lock`,
      `test_unknown_email_burst_locks_identically`.
      PostgreSQL reference: `record_login_failure()` / `clear_login_guard()` in
      `db/postgres_schema.sql` (not executed here).
- [x] Sign-in failures are identical for a registered email with a wrong password and an
      unregistered email: same 401 `INVALID_CREDENTIALS` code/message/keys and the same raw
      body bytes (`attempts_remaining` 4,3,2,1), the same lockout (5th failure -> 423
      `ACCOUNT_LOCKED` with the same body), and the same refusal while locked even with the
      correct password. Both paths verify a PBKDF2-SHA256 hash (a dummy hash for unknown
      emails) and share one guard table (`login_guard`, keyed by SHA-256 of the normalized
      email). Tests: `test_login_enumeration.py::
      test_wrong_password_and_unknown_email_are_byte_identical_through_lockout`,
      `test_unknown_email_also_gets_the_same_pbkdf2_work`,
      `test_lockout_is_per_email_and_does_not_block_other_accounts`,
      `test_successful_login_clears_the_failure_counter`.
- [x] Registration never accepts privilege fields (`role`, `is_admin`, ...).
      Test: `test_privilege_fields_in_registration_are_ignored`.
- [x] Non-Bearer `Authorization` schemes -> 401.
      Test: `test_missing_and_malformed_tokens`.

## 3. Teams & join codes

- [x] Join codes are stored hashed (SHA-256), shown in plaintext only on create / rotate.
      Test: `test_teams.py::test_create_team_and_second_create_conflict`.
- [x] Only the team owner can rotate, disable or lock joining (members get 403).
      Test: `test_member_joins_with_code_and_cannot_manage_team`.
- [x] Rotating invalidates the old code; codes can expire; join can be disabled or locked.
      Tests: `test_rotate_invalidates_old_code`, `test_disabled_code_and_invalid_status`,
      `test_team_join_lock_blocks_new_members`, `test_expiring_join_code`.
- [x] Repeated wrong codes lock the user out of joining (423 `JOIN_LOCKED`).
      Test: `test_wrong_code_lockout`.

## 4. Quotas & concurrency

- [x] Per-team daily request limit, monthly token limit, monthly spend cap and
      max concurrent requests all enforced atomically -> 429 `QUOTA_EXCEEDED`.
      Tests: `test_quota.py::test_daily_request_limit_returns_429`,
      `test_monthly_token_limit_returns_429`, `test_monthly_spend_cap_returns_429`,
      `test_concurrent_request_limit_returns_429`.
- [x] **Worst-case pre-reservation**: before the provider is called, the request reserves
      `estimate_tokens(prompt) + max_output_tokens` and its price. The check
      `used + reserved + estimate <= limit` runs in one `BEGIN IMMEDIATE` transaction and
      stores the estimate on the in-flight row. A request that would cross a limit gets
      429 with **zero usage recorded** and no provider call (`ai_calls` has no row):
      monthly token limit 60 with a 180-token estimate (`test_quota.py::
      test_monthly_token_limit_returns_429`, `test_quota_reservation.py::
      test_token_limit_60_blocks_before_provider_call`), spend cap $0.00001 with a
      $0.0001815 estimate (`test_quota.py::test_monthly_spend_cap_returns_429`,
      `test_quota_reservation.py::test_cost_cap_0_00001_blocks_before_provider_call`).
- [x] Settlement: `quota.charge` records only the actual usage (estimate above actual ->
      the remainder is returned; the quota summary exposes `used`, `reserved`, `remaining`).
      Tests: `test_estimate_above_actual_returns_the_remainder`,
      `test_token_limit_60_allows_only_requests_whose_estimate_fits`,
      `test_cost_cap_allows_only_requests_whose_estimate_fits`.
- [x] Burst safety including reservations: 25 simultaneous requests against a daily limit
      of 5 give exactly 5 successes; 8 simultaneous slow requests against a concurrency
      limit of 3 give exactly 3 successes; 20 simultaneous requests against a 300-token
      limit (19-token estimate each) give exactly 15 successes and never exceed 300 tokens;
      12 simultaneous requests against a $0.00006 cap (2 x $0.0000255) give exactly 2
      successes and never exceed the cap.
      Tests: `test_quota_concurrency.py::test_daily_quota_is_atomic_under_burst`,
      `test_concurrency_limit_is_atomic_under_burst`,
      `test_quota_reservation.py::test_token_limit_is_atomic_under_burst`,
      `test_cost_limit_is_atomic_under_burst`.
- [x] Failed provider calls (error / timeout / server error) release the request counter and
      the whole token/cost reservation; a client disconnect returns the whole token/cost
      reservation (request counted once, charged 0).
      Tests: `test_quota.py::test_provider_error_and_timeout_release_the_reserved_request`,
      `test_quota_reservation.py::test_provider_error_and_timeout_release_full_reservation`,
      `test_sse_provider_error_releases_reservation`,
      `test_sse_client_disconnect_returns_full_reservation`.
- [x] SSE uses the same pre-reservation and settlement: limits are checked before the
      `200 text/event-stream` is committed (429 JSON, nothing consumed), the estimate is
      held while streaming (a concurrent request is blocked by the reservation) and only
      the actual usage is charged afterwards.
      Tests: `test_sse_token_limit_blocks_before_stream`, `test_sse_cost_cap_blocks_before_stream`,
      `test_sse_reserves_while_inflight_and_settles_actual_usage`.
- [x] Provider overshoot (actual > reserved) is accounted in full and audited as
      `quota_overshoot` in `audit_log`; the mock adapter is bounded by `max_tokens`
      (`<= MOCK_MAX_OUTPUT_TOKENS`), so it does not overshoot in practice.
      Test: `test_quota_reservation.py::OvershootAndMigrationTests::
      test_overshoot_is_audited_and_old_database_is_migrated`.
- [x] Old SQLite databases are migrated additively (`reserved_tokens` / `reserved_cost_usd`
      columns added to `inflight_requests`, `login_guard` table created).
      Test: same test as above.
- [x] Stale in-flight slots expire after `INFLIGHT_TTL_SECONDS` (default 120 s) and their
      reservation is reclaimed with them.
- [x] Limits are managed only through the admin API (`X-Admin-Key`), with range checks.
      Tests: `test_admin_limit_validation_and_unknown_team`, `test_admin_api_auth`,
      `AdminDisabledTest::test_admin_api_disabled_without_key`.

## 5. Secrets

- [x] AI provider key is read from the process environment (`AI_PROVIDER_API_KEY`)
      inside `server/mock_ai.py` only; never logged, never returned, not even its length.
      Test: `test_secret_handling.py::test_provider_key_never_leaves_the_server`
      (scans `/healthz`, `/api/config`, auth, team, note, chat, stream, usage,
      admin and error responses).
- [x] Admin API is disabled completely when `ADMIN_API_KEY` is unset; key comparison
      uses `hmac.compare_digest`.
      Tests: `AdminDisabledTest::test_admin_api_disabled_without_key`, `test_admin_api_auth`.
- [x] `scripts/check_no_secrets.py` (run in CI) rejects committed email addresses
      (outside example domains / GitHub noreply), Korean mobile numbers, common
      API token prefixes and PEM private keys.

## 6. Input validation & injection resistance

- [x] Every SQL statement uses `?` parameter binding; no string-formatted SQL values.
- [x] Path ids must match `^[0-9]{1,18}$` -> SQL injection strings are 400 `INVALID_ID`.
      Test: `test_sql_injection.py::test_note_id_path_rejects_injection_strings`.
- [x] Search terms are bound parameters and LIKE wildcards (`%`, `_`, `\`) are escaped.
      Tests: `test_search_term_is_parameter_bound`, `test_like_wildcards_are_escaped`.
- [x] Injection payloads stored as data stay data.
      Test: `test_stored_injection_text_is_data_not_sql`.
- [x] Body must be a JSON object within `MAX_BODY_BYTES` (default 64 KiB); malformed
      or oversized bodies get 400 / 413 without crashing the server.
      Test: `test_malformed_json_and_oversized_body`.
- [x] All fields are type-, length- and range-checked (`server/util.py`).
      Tests: `test_register_validation`, `test_note_validation`,
      `test_team_name_validation`, `test_query_parameter_validation`,
      `test_stream_validation_errors`.

## 7. HTTP hardening

- [x] JSON responses carry `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
      `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`,
      `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
      Test: `test_secret_handling.py::test_security_headers_on_api_responses`.
- [x] Internal errors return a generic 500 body without stack traces.
- [ ] TLS termination is **not** included (deploy behind a TLS-terminating proxy).
- [ ] Rate limiting per IP is **not** included (per-team quota only).

## 8. Data & persistence

- [x] State (users, tokens, teams, notes, quota usage, audit log) survives a server
      restart against the same SQLite file.
      Test: `test_persistence.py::test_state_survives_restart`.
- [ ] Automated backups / retention are deployment concerns and are not included.

## 9. Reference-only PostgreSQL files

- [ ] `db/postgres_schema.sql` and `db/rls_policies.sql` are reference DDL and have
      **not** been executed against a live PostgreSQL server in this repository.
      Run them and the sanity checks noted in `db/rls_policies.sql` before relying
      on them in production.
- [x] Reviewed for least privilege (static review only): the three `SECURITY DEFINER`
      quota functions set `SET search_path = public, pg_temp`; EXECUTE is revoked from
      PUBLIC for them and `REVOKE ALL ... FROM PUBLIC` removes PUBLIC access to the
      `public`/`app` schemas, tables, sequences and functions. A commented minimal GRANT
      template for the application role lists only what the API needs.
- [x] `reserve_ai_quota(team_id, estimated_tokens, estimated_cost_usd, inflight_ttl_seconds)`
      mirrors the SQLite pre-reservation (`reserved_tokens` / `reserved_cost_usd` columns on
      `inflight_requests`, `used + reserved + estimate <= limit`); `charge_ai_usage` settles
      actual usage and audits overshoot; `release_ai_reservation` returns the reservation.
      Return type of `reserve_ai_quota` includes `reserved_tokens` / `reserved_cost_usd`.
