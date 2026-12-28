-- ============================================================================
-- multi-tenant-ai-backend-starter - PostgreSQL Row Level Security policies
-- ============================================================================
-- STATUS: REFERENCE ONLY. The automated tests in this repository run against
-- the SQLite starter (which enforces the same predicate in server/tenant.py).
-- This file has NOT been executed against a live PostgreSQL server here.
--
-- Model: deny by default.
--   Every tenant-owned row carries team_id. The policy predicate compares it
--   with app.current_team_id(), which the API service sets per transaction:
--
--     BEGIN;
--     SET LOCAL app.user_id = '42';
--     SET LOCAL app.team_id = '7';     -- omit / '' when the user has no team
--     ... queries ...
--     COMMIT;
--
--   The application connects as a role that does NOT own the tables (for
--   example app_api below); table owners and BYPASSRLS roles bypass RLS.
--   Do NOT add FORCE ROW LEVEL SECURITY here: the SECURITY DEFINER quota
--   functions in db/postgres_schema.sql are owned by the same role and rely
--   on that ownership to maintain usage rows the client role cannot touch.
--
--   Tables with NO policy and RLS enabled are effectively closed to the
--   application role (auth_tokens, join_guard, login_guard, usage_*, inflight_requests,
--   ai_calls, audit_log). Only the SECURITY DEFINER functions / operator
--   role write or read them.
--
--   Privileges: PUBLIC gets nothing (REVOKEs at the bottom); the minimal GRANT
--   template for the application role is listed there as comments (manual,
--   role name/password must be chosen by the operator).
-- ============================================================================

BEGIN;

CREATE SCHEMA IF NOT EXISTS app;

-- --------------------------------------------------------------------------- helpers
CREATE OR REPLACE FUNCTION app.current_user_id() RETURNS bigint
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT NULLIF(current_setting('app.user_id', true), '')::bigint
$$;

CREATE OR REPLACE FUNCTION app.current_team_id() RETURNS bigint
LANGUAGE sql STABLE
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT NULLIF(current_setting('app.team_id', true), '')::bigint
$$;

-- SECURITY DEFINER: reads team_members on behalf of the caller without letting
-- the caller see other teams' membership rows.
CREATE OR REPLACE FUNCTION app.is_team_owner() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.team_members m
     WHERE m.team_id = app.current_team_id()
       AND m.user_id = app.current_user_id()
       AND m.role = 'owner'
  )
$$;

-- --------------------------------------------------------------------------- enable RLS on every table
ALTER TABLE public.users             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.auth_tokens       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.teams             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.team_members      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.join_guard        ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.team_limits       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notes             ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_daily       ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_monthly     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.usage_ledger      ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.inflight_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.ai_calls          ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_log         ENABLE ROW LEVEL SECURITY;

-- --------------------------------------------------------------------------- users: self read only
DROP POLICY IF EXISTS users_select_self ON public.users;
CREATE POLICY users_select_self ON public.users
  FOR SELECT USING (id = app.current_user_id());
-- No INSERT/UPDATE/DELETE policy: credentials are managed by the service role.
-- (If the API role must register users itself, add a SECURITY DEFINER function
--  or run registration with the service role.)

-- --------------------------------------------------------------------------- teams
DROP POLICY IF EXISTS teams_select_own ON public.teams;
CREATE POLICY teams_select_own ON public.teams
  FOR SELECT USING (id = app.current_team_id());

DROP POLICY IF EXISTS teams_insert_self ON public.teams;
CREATE POLICY teams_insert_self ON public.teams
  FOR INSERT WITH CHECK (created_by = app.current_user_id());

DROP POLICY IF EXISTS teams_update_owner ON public.teams;
CREATE POLICY teams_update_owner ON public.teams
  FOR UPDATE USING (id = app.current_team_id() AND app.is_team_owner())
  WITH CHECK (id = app.current_team_id());

-- --------------------------------------------------------------------------- team_members
DROP POLICY IF EXISTS team_members_select_team ON public.team_members;
CREATE POLICY team_members_select_team ON public.team_members
  FOR SELECT USING (team_id = app.current_team_id());
-- Membership rows are written by the service (create team / join with code).

-- --------------------------------------------------------------------------- team_limits: read own team only
DROP POLICY IF EXISTS team_limits_select_team ON public.team_limits;
CREATE POLICY team_limits_select_team ON public.team_limits
  FOR SELECT USING (team_id = app.current_team_id());
-- Writes: operator / service role only (admin API).

-- --------------------------------------------------------------------------- notes: full CRUD inside own team
DROP POLICY IF EXISTS notes_select_team ON public.notes;
CREATE POLICY notes_select_team ON public.notes
  FOR SELECT USING (team_id = app.current_team_id());

DROP POLICY IF EXISTS notes_insert_team ON public.notes;
CREATE POLICY notes_insert_team ON public.notes
  FOR INSERT WITH CHECK (team_id = app.current_team_id() AND created_by = app.current_user_id());

DROP POLICY IF EXISTS notes_update_team ON public.notes;
CREATE POLICY notes_update_team ON public.notes
  FOR UPDATE USING (team_id = app.current_team_id())
  WITH CHECK (team_id = app.current_team_id());

DROP POLICY IF EXISTS notes_delete_team ON public.notes;
CREATE POLICY notes_delete_team ON public.notes
  FOR DELETE USING (team_id = app.current_team_id());

-- --------------------------------------------------------------------------- usage: own-team read only
DROP POLICY IF EXISTS usage_daily_select_team ON public.usage_daily;
CREATE POLICY usage_daily_select_team ON public.usage_daily
  FOR SELECT USING (team_id = app.current_team_id());

DROP POLICY IF EXISTS usage_monthly_select_team ON public.usage_monthly;
CREATE POLICY usage_monthly_select_team ON public.usage_monthly
  FOR SELECT USING (team_id = app.current_team_id());

-- usage_ledger, inflight_requests, ai_calls, audit_log: no client policies.
-- They are written and read by the SECURITY DEFINER functions and the
-- operator/service role only.

-- --------------------------------------------------------------------------- privileges (deny by default)
-- These REVOKEs are executable as written and do not depend on any role name.
-- PostgreSQL gives PUBLIC USAGE on schema public and EXECUTE on new functions
-- by default; remove both so only explicitly granted roles can read/write
-- tables or call the SECURITY DEFINER quota functions.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA app FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA app FROM PUBLIC;

-- --------------------------------------------------------------------------- suggested privileges (manual)
-- Run once per database as the owner role; adapt the role name and password.
-- The application role must NOT own the tables (owners bypass RLS).
--
--   CREATE ROLE app_api LOGIN PASSWORD 'replace-me';
--   -- schema access (USAGE only; no CREATE)
--   GRANT USAGE ON SCHEMA public, app TO app_api;
--   -- tenant data the API reads/writes directly (RLS still applies)
--   GRANT SELECT, INSERT, UPDATE, DELETE ON public.notes TO app_api;
--   GRANT SELECT, INSERT, UPDATE ON public.teams TO app_api;
--   GRANT SELECT ON public.team_members, public.team_limits, public.users TO app_api;
--   GRANT SELECT ON public.usage_daily, public.usage_monthly TO app_api;
--   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_api;
--   -- functions used by the RLS policy predicates
--   GRANT EXECUTE ON FUNCTION app.current_user_id(), app.current_team_id(), app.is_team_owner() TO app_api;
--   -- SECURITY DEFINER quota functions (EXECUTE was revoked from PUBLIC above and
--   -- at the bottom of db/postgres_schema.sql): grant EXECUTE to app_api only.
--   GRANT EXECUTE ON FUNCTION public.reserve_ai_quota(bigint, bigint, numeric, integer) TO app_api;
--   GRANT EXECUTE ON FUNCTION public.charge_ai_usage(bigint, bigint, bigint, text, text, text, text,
--                                                    integer, integer, numeric, text, text, bigint, numeric) TO app_api;
--   GRANT EXECUTE ON FUNCTION public.release_ai_reservation(bigint, bigint, text, text) TO app_api;
--   -- SECURITY DEFINER login-guard functions (atomic failed-sign-in accounting,
--   -- EXECUTE revoked from PUBLIC at the bottom of db/postgres_schema.sql):
--   GRANT EXECUTE ON FUNCTION public.record_login_failure(text, integer, integer) TO app_api;
--   GRANT EXECUTE ON FUNCTION public.clear_login_guard(text) TO app_api;
--   -- Nothing else: usage_ledger, inflight_requests, ai_calls, audit_log, auth_tokens,
--   -- join_guard and login_guard have no client grants and no RLS policies; they are
--   -- touched only through the SECURITY DEFINER functions / the operator role.
--   --
--   -- sanity check that RLS and privileges are effective:
--   --   as app_api:  SET LOCAL app.team_id = '1'; SELECT count(*) FROM notes;  -- only team 1
--   --   as app_api:  INSERT INTO notes (team_id, ...) VALUES (2, ...);          -- ERROR 42501
--   --   as app_api:  SELECT * FROM audit_log;                                   -- ERROR 42501
--   --   as public:   SELECT public.reserve_ai_quota(1, 180, 0.00021);            -- ERROR 42501
-- ============================================================================

COMMIT;
