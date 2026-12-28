"""Regression tests for worst-case quota pre-reservation (tokens + cost).

Covers the two P0 defects:
  * a monthly token limit of 60 used to let a call through that consumed 159 tokens
  * a monthly spend cap of $0.00001 used to let a call through that cost $0.000126

After the fix, the worst-case estimate (prompt_tokens + max_output_tokens and
its price) is reserved atomically inside ``quota.reserve`` BEFORE the provider
is called; a request that would cross the limit gets 429 QUOTA_EXCEEDED with
zero usage recorded. Actual usage is settled on completion and the unused part
of the reservation is returned; errors / timeouts / client disconnects release
the reservation. The same path is exercised for non-streaming and SSE.
"""
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import support
from support import ServerProcess, admin_request, new_user_with_team, request, sse_request


class QuotaPreReservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(
            ADMIN_API_KEY=support.ADMIN_KEY,
            AI_PROVIDER_TIMEOUT_SECONDS="0.2",
            MOCK_AI_CHUNK_DELAY_MS="1",
            MOCK_AI_SLOW_CHUNK_DELAY_MS="40",
            MOCK_AI_SLOW_RESPONSE_MS="300",
        ).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    # ------------------------------------------------------------------ helpers
    def _team(self):
        return new_user_with_team(self.port, f"resv-{self._testMethodName}@example.com",
                                  f"Resv {self._testMethodName}")

    def _set_limits(self, team_id, **limits):
        r = admin_request(self.port, "PATCH", f"/api/admin/teams/{team_id}/limits", limits)
        self.assertEqual(r["status"], 200, r)
        return r["json"]["limits"]

    def _usage(self, token):
        r = request(self.port, "GET", "/api/usage", token=token)
        self.assertEqual(r["status"], 200, r)
        return r["json"]["quota"]

    def _chat(self, token, prompt="hello there", **extra):
        return request(self.port, "POST", "/api/ai/chat", {"prompt": prompt, **extra}, token=token)

    def _team_ai_calls(self, team_id):
        calls = admin_request(self.port, "GET", "/api/admin/ai-calls?limit=500")["json"]["ai_calls"]
        return [c for c in calls if c["team_id"] == team_id]

    def _burst(self, count, make_call):
        barrier = threading.Barrier(count)
        results = [None] * count

        def worker(index):
            barrier.wait()
            results[index] = make_call(index)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        return results

    # ------------------------------------------- defect 1: monthly token limit
    def test_token_limit_60_blocks_before_provider_call(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=60)

        # "x"*240 = 60 prompt tokens; default output cap 120 -> estimate 180 > 60.
        # Before the fix this returned 200 and consumed 159 tokens.
        r = self._chat(team["token"], prompt="x" * 240)
        self.assertEqual(r["status"], 429, r)
        err = r["json"]["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "monthly_tokens")
        self.assertEqual(err["limit"], 60)
        self.assertEqual(err["used"], 0)
        self.assertEqual(err["reserved"], 0)
        self.assertEqual(err["requested"], 180)
        self.assertIn("reset_at", err)

        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 60)
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)
        # The provider was never called: no ai_calls row, no ledger row.
        self.assertEqual(self._team_ai_calls(team["team_id"]), [])

        # Even a tiny prompt is blocked when its worst case (1 + 120 = 121) > 60.
        r2 = self._chat(team["token"], prompt="hi")
        self.assertEqual(r2["status"], 429)
        self.assertEqual(r2["json"]["error"]["scope"], "monthly_tokens")
        self.assertEqual(r2["json"]["error"]["requested"], 121)
        self.assertEqual(self._usage(team["token"])["monthly_tokens"]["used"], 0)

    def test_token_limit_60_allows_only_requests_whose_estimate_fits(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=60)

        # 1 prompt + 16 output tokens = estimate 17 <= 60 -> allowed, actual 17 charged.
        ok = self._chat(team["token"], prompt="hi", max_tokens=16)
        self.assertEqual(ok["status"], 200, ok)
        self.assertEqual(ok["json"]["usage"]["total_tokens"], 17)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 17)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 43)

        # Second identical request: 17 + 17 = 34 <= 60 -> allowed.
        ok2 = self._chat(team["token"], prompt="hi", max_tokens=16)
        self.assertEqual(ok2["status"], 200)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 34)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 26)

        # Third: 34 + 17 = 51 <= 60 -> allowed.
        self.assertEqual(self._chat(team["token"], prompt="hi", max_tokens=16)["status"], 200)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 51)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 9)

        # Fourth: 51 + 17 = 68 > 60 -> blocked, nothing consumed.
        blocked = self._chat(team["token"], prompt="hi", max_tokens=16)
        self.assertEqual(blocked["status"], 429)
        self.assertEqual(blocked["json"]["error"]["scope"], "monthly_tokens")
        self.assertEqual(blocked["json"]["error"]["used"], 51)
        self.assertEqual(blocked["json"]["error"]["requested"], 17)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 51)
        self.assertLessEqual(usage["monthly_tokens"]["used"], 60)

    # ------------------------------------------- defect 2: monthly spend cap
    def test_cost_cap_0_00001_blocks_before_provider_call(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_spend_cap_usd=0.00001)

        # Before the fix this returned 200 and spent $0.000126 (12.6x the cap).
        r = self._chat(team["token"], prompt="hello there")
        self.assertEqual(r["status"], 429, r)
        err = r["json"]["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "monthly_spend")
        self.assertEqual(err["limit"], 0.00001)
        self.assertEqual(err["used"], 0)
        self.assertEqual(err["reserved"], 0)
        self.assertAlmostEqual(err["requested"], 0.0001815, places=10)

        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_spend_usd"]["used"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["remaining"], 0.00001)
        self.assertEqual(usage["monthly_tokens"]["used"], 0)
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(self._team_ai_calls(team["team_id"]), [])

    def test_cost_cap_allows_only_requests_whose_estimate_fits(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_spend_cap_usd=0.00005)

        # estimate for "hello there" + 16 output tokens = $0.0000255 <= 0.00005.
        ok = self._chat(team["token"], prompt="hello there", max_tokens=16)
        self.assertEqual(ok["status"], 200, ok)
        self.assertAlmostEqual(ok["json"]["usage"]["cost_usd"], 0.0000255, places=10)
        usage = self._usage(team["token"])
        self.assertAlmostEqual(usage["monthly_spend_usd"]["used"], 0.0000255, places=10)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertAlmostEqual(usage["monthly_spend_usd"]["remaining"], 0.0000245, places=10)

        # 0.0000255 (used) + 0.0000255 (estimate) = 0.000051 > 0.00005 -> 429, unchanged.
        blocked = self._chat(team["token"], prompt="hello again", max_tokens=16)
        self.assertEqual(blocked["status"], 429)
        self.assertEqual(blocked["json"]["error"]["scope"], "monthly_spend")
        self.assertAlmostEqual(blocked["json"]["error"]["used"], 0.0000255, places=8)
        self.assertAlmostEqual(self._usage(team["token"])["monthly_spend_usd"]["used"], 0.0000255, places=10)

    # -------------------------------------------------- burst atomicity (tokens)
    def test_token_limit_is_atomic_under_burst(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=300, daily_requests=100,
                         max_concurrent_requests=50)

        # Each request estimates 3 + 16 = 19 tokens; 300 // 19 = 15 fit exactly (285).
        results = self._burst(20, lambda i: request(
            self.port, "POST", "/api/ai/chat",
            {"prompt": "hello there", "max_tokens": 16}, token=team["token"]))

        ok = [r for r in results if r["status"] == 200]
        blocked = [r for r in results if r["status"] == 429]
        self.assertEqual(len(ok), 15, f"expected exactly 15 successes, got {len(ok)}")
        self.assertEqual(len(blocked), 5)
        for r in blocked:
            self.assertEqual(r["json"]["error"]["code"], "QUOTA_EXCEEDED")
            self.assertEqual(r["json"]["error"]["scope"], "monthly_tokens")

        usage = self._usage(team["token"])
        charged = sum(r["json"]["usage"]["total_tokens"] for r in ok)
        self.assertEqual(charged, 15 * 19)
        self.assertEqual(usage["monthly_tokens"]["used"], charged)
        self.assertLessEqual(usage["monthly_tokens"]["used"], 300)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)
        self.assertEqual(usage["daily_requests"]["used"], 15)

    # ---------------------------------------------------- burst atomicity (cost)
    def test_cost_limit_is_atomic_under_burst(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_spend_cap_usd=0.00006, daily_requests=100,
                         max_concurrent_requests=50)

        # Each request estimates $0.0000255; two fit ($0.000051), the third does not.
        results = self._burst(12, lambda i: request(
            self.port, "POST", "/api/ai/chat",
            {"prompt": "hello there", "max_tokens": 16}, token=team["token"]))

        ok = [r for r in results if r["status"] == 200]
        blocked = [r for r in results if r["status"] == 429]
        self.assertEqual(len(ok), 2, f"expected exactly 2 successes, got {len(ok)}")
        self.assertEqual(len(blocked), 10)
        for r in blocked:
            self.assertEqual(r["json"]["error"]["code"], "QUOTA_EXCEEDED")
            self.assertEqual(r["json"]["error"]["scope"], "monthly_spend")

        usage = self._usage(team["token"])
        charged = round(sum(r["json"]["usage"]["cost_usd"] for r in ok), 10)
        self.assertAlmostEqual(charged, 0.000051, places=10)
        self.assertAlmostEqual(usage["monthly_spend_usd"]["used"], charged, places=10)
        self.assertLessEqual(usage["monthly_spend_usd"]["used"], 0.00006)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

    # ------------------------------------------------ settlement / release
    def test_estimate_above_actual_returns_the_remainder(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=1000, monthly_spend_cap_usd=1.0)

        # estimate = 3 + 120 = 123 tokens / $0.0001815; actual = 3 + 83 = 86 / $0.000126.
        r = self._chat(team["token"], prompt="hello there")
        self.assertEqual(r["status"], 200, r)
        self.assertEqual(r["json"]["usage"]["total_tokens"], 86)
        quota = r["json"]["quota"]
        self.assertEqual(quota["monthly_tokens"]["used"], 86)
        self.assertEqual(quota["monthly_tokens"]["reserved"], 0)
        self.assertEqual(quota["monthly_tokens"]["remaining"], 1000 - 86)
        self.assertAlmostEqual(quota["monthly_spend_usd"]["used"], 0.000126, places=8)
        self.assertEqual(quota["monthly_spend_usd"]["reserved"], 0)

    def test_provider_error_and_timeout_release_full_reservation(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=200, monthly_spend_cap_usd=0.0005,
                         daily_requests=5)

        err = self._chat(team["token"], prompt="hello there", simulate="error")
        self.assertEqual(err["status"], 502)
        self.assertEqual(err["json"]["error"]["code"], "AI_PROVIDER_ERROR")
        usage = self._usage(team["token"])
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["monthly_requests"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 200)
        self.assertEqual(usage["monthly_spend_usd"]["used"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

        timeout = self._chat(team["token"], prompt="hello there", simulate="timeout")
        self.assertEqual(timeout["status"], 504)
        self.assertEqual(timeout["json"]["error"]["code"], "AI_TIMEOUT")
        usage = self._usage(team["token"])
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["used"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

        # Full allowance is still available after the failed calls.
        ok = self._chat(team["token"], prompt="hello there", max_tokens=16)
        self.assertEqual(ok["status"], 200)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 19)
        self.assertEqual(usage["daily_requests"]["used"], 1)

    # ---------------------------------------------------- SSE: same reservation
    def test_sse_token_limit_blocks_before_stream(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=60)

        status, events, raw = sse_request(self.port, "/api/ai/chat/stream",
                                          {"prompt": "x" * 240}, token=team["token"])
        self.assertEqual(status, 429, raw)
        self.assertEqual(events, [])
        err = json.loads(raw)["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "monthly_tokens")
        self.assertEqual(err["used"], 0)
        self.assertEqual(err["requested"], 180)

        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)
        self.assertEqual(self._team_ai_calls(team["team_id"]), [])

    def test_sse_cost_cap_blocks_before_stream(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_spend_cap_usd=0.00001)

        status, events, raw = sse_request(self.port, "/api/ai/chat/stream",
                                          {"prompt": "hello there"}, token=team["token"])
        self.assertEqual(status, 429, raw)
        self.assertEqual(events, [])
        err = json.loads(raw)["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "monthly_spend")
        self.assertEqual(err["used"], 0)
        self.assertAlmostEqual(err["requested"], 0.0001815, places=10)

        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_spend_usd"]["used"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(usage["daily_requests"]["used"], 0)

    def test_sse_reserves_while_inflight_and_settles_actual_usage(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=120, daily_requests=10)

        # stream estimate = 3 + 100 = 103 <= 120. While it is in flight the
        # reservation leaves only 17 tokens, so a 19-token request is blocked;
        # after completion only the actual 86 tokens are charged and it fits.
        holder = {}

        def run_stream():
            holder["result"] = sse_request(self.port, "/api/ai/chat/stream",
                                           {"prompt": "hello there", "max_tokens": 100,
                                            "simulate": "slow"}, token=team["token"])

        worker = threading.Thread(target=run_stream)
        worker.start()

        reserved = 0
        deadline = time.time() + 5
        while time.time() < deadline:
            q = self._usage(team["token"])
            if q["concurrent_requests"]["in_flight"] == 1:
                reserved = q["monthly_tokens"]["reserved"]
                break
            time.sleep(0.02)
        self.assertEqual(reserved, 103, "in-flight SSE request did not hold its token reservation")
        mid = self._usage(team["token"])
        self.assertEqual(mid["monthly_tokens"]["used"], 0)
        self.assertEqual(mid["monthly_tokens"]["remaining"], 17)

        during = self._chat(team["token"], prompt="hello there", max_tokens=16)
        self.assertEqual(during["status"], 429)
        self.assertEqual(during["json"]["error"]["scope"], "monthly_tokens")
        self.assertEqual(during["json"]["error"]["reserved"], 103)

        worker.join(timeout=15)
        status, events, raw = holder["result"]
        self.assertEqual(status, 200, raw)
        names = [name for name, _ in events]
        self.assertEqual(names[0], "meta")
        self.assertEqual(names[-2:], ["usage", "done"])
        stream_usage = events[-2][1]
        self.assertEqual(stream_usage["total_tokens"], 86)

        q = self._usage(team["token"])
        self.assertEqual(q["monthly_tokens"]["used"], 86)
        self.assertEqual(q["monthly_tokens"]["reserved"], 0)
        self.assertEqual(q["monthly_tokens"]["remaining"], 34)
        self.assertEqual(q["concurrent_requests"]["in_flight"], 0)
        self.assertEqual(stream_usage["quota"]["monthly_tokens"]["used"], 86)

        # 86 + 19 = 105 <= 120 -> the blocked request now fits.
        after = self._chat(team["token"], prompt="hello there", max_tokens=16)
        self.assertEqual(after["status"], 200)
        self.assertEqual(self._usage(team["token"])["monthly_tokens"]["used"], 105)

    def test_sse_provider_error_releases_reservation(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=200, monthly_spend_cap_usd=0.0005)

        status, events, _ = sse_request(self.port, "/api/ai/chat/stream",
                                        {"prompt": "hello there", "simulate": "error"},
                                        token=team["token"])
        self.assertEqual(status, 200)
        self.assertEqual([name for name, _ in events], ["meta", "error"])
        q = self._usage(team["token"])
        self.assertEqual(q["daily_requests"]["used"], 0)
        self.assertEqual(q["monthly_tokens"]["used"], 0)
        self.assertEqual(q["monthly_tokens"]["reserved"], 0)
        self.assertEqual(q["monthly_tokens"]["remaining"], 200)
        self.assertEqual(q["monthly_spend_usd"]["used"], 0)
        self.assertEqual(q["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(q["concurrent_requests"]["in_flight"], 0)

        status, events, _ = sse_request(self.port, "/api/ai/chat/stream",
                                        {"prompt": "hello there", "simulate": "timeout"},
                                        token=team["token"])
        self.assertEqual(status, 200)
        self.assertEqual([name for name, _ in events], ["meta", "error"])
        q = self._usage(team["token"])
        self.assertEqual(q["daily_requests"]["used"], 0)
        self.assertEqual(q["monthly_tokens"]["used"], 0)
        self.assertEqual(q["monthly_tokens"]["reserved"], 0)
        self.assertEqual(q["monthly_spend_usd"]["used"], 0)
        self.assertEqual(q["concurrent_requests"]["in_flight"], 0)

    def test_sse_client_disconnect_returns_full_reservation(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=200, monthly_spend_cap_usd=0.0005)

        body = json.dumps({"prompt": "disconnect me early", "max_tokens": 120,
                           "simulate": "slow"}).encode()
        raw_request = (
            "POST /api/ai/chat/stream HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {team['token']}\r\n"
            "Content-Type: application/json\r\n"
            "Accept: text/event-stream\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + body
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.settimeout(5)
        sock.sendall(raw_request)
        buffer = b""
        while b"event: meta" not in buffer:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buffer += chunk
        self.assertIn(b"event: meta", buffer)
        sock.close()

        deadline = time.time() + 10
        record = None
        while time.time() < deadline:
            matches = [c for c in self._team_ai_calls(team["team_id"]) if c["stream"] == 1]
            if matches and matches[0]["status"] == "client_disconnected":
                record = matches[0]
                break
            time.sleep(0.1)
        self.assertIsNotNone(record, "disconnect was not recorded as client_disconnected")

        q = self._usage(team["token"])
        self.assertEqual(q["concurrent_requests"]["in_flight"], 0)
        self.assertEqual(q["daily_requests"]["used"], 1)          # the request itself is counted
        self.assertEqual(q["monthly_tokens"]["used"], 0)          # full token reservation returned
        self.assertEqual(q["monthly_tokens"]["reserved"], 0)
        self.assertEqual(q["monthly_tokens"]["remaining"], 200)
        self.assertEqual(q["monthly_spend_usd"]["used"], 0)       # full cost reservation returned
        self.assertEqual(q["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(q["monthly_spend_usd"]["remaining"], 0.0005)


class OvershootAndMigrationTests(unittest.TestCase):
    """In-process checks for the overshoot audit trail and additive migration.

    Runs in a short subprocess so the server modules' environment (DB_PATH) is
    isolated from the HTTP server tests above.
    """

    def test_overshoot_is_audited_and_old_database_is_migrated(self):
        script = r"""
import os, sqlite3, sys, json
server = sys.argv[1]
db_path = sys.argv[2]
os.environ["DB_PATH"] = db_path
# Simulate a database created by the previous version (no reservation columns).
conn = sqlite3.connect(db_path)
conn.executescript('''
CREATE TABLE inflight_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  team_id INTEGER NOT NULL,
  started_at TEXT NOT NULL
);
''')
conn.execute("INSERT INTO inflight_requests (team_id, started_at) VALUES (1, '2026-01-01T00:00:00.000Z')")
conn.commit()
conn.close()

sys.path.insert(0, server)
import db, quota
db.init_db()
cols = {r["name"] for r in db.connect().execute("PRAGMA table_info(inflight_requests)").fetchall()}
assert {"reserved_tokens", "reserved_cost_usd"} <= cols, cols
conn = db.connect()
conn.execute("INSERT INTO users (id, email, display_name, password_salt, password_hash, created_at) "
             "VALUES (1, 'a@example.com', 'A', 's', 'h', '2026-01-01T00:00:00.000Z')")
conn.execute("INSERT INTO teams (id, name, created_by, created_at) "
             "VALUES (1, 'T', 1, '2026-01-01T00:00:00.000Z')")
quota.ensure_limits(conn, 1)
# Reserve a small estimate, then have the provider report more than reserved.
slot = quota.reserve(conn, 1, estimated_tokens=10, estimated_cost_usd=0.00001)
out = quota.charge(conn, 1, slot["slot_id"], 1, day=slot["day"], month=slot["month"], endpoint="/api/ai/chat",
                   model="mock-ai-v1", prompt_tokens=30, completion_tokens=70, cost_usd=0.0002,
                   request_id="req_test", reserved_tokens=slot["reserved_tokens"],
                   reserved_cost_usd=slot["reserved_cost_usd"])
row = conn.execute("SELECT * FROM usage_monthly WHERE team_id = 1").fetchone()
audit = conn.execute("SELECT * FROM audit_log WHERE action = 'quota_overshoot'").fetchall()
inflight = conn.execute("SELECT COUNT(*) AS c FROM inflight_requests").fetchone()["c"]
print(json.dumps({
  "overshoot_tokens": out["overshoot_tokens"],
  "overshoot_cost_usd": out["overshoot_cost_usd"],
  "released_tokens": out["released_tokens"],
  "monthly_tokens": row["tokens"],
  "monthly_cost": row["cost_usd"],
  "audit_count": len(audit),
  "audit_detail": audit[0]["detail"] if audit else None,
  "inflight_left": inflight,
}))
"""
        workdir = tempfile.mkdtemp(prefix="mt-overshoot-")
        db_path = f"{workdir}/app.db"
        proc = subprocess.run(
            [sys.executable, "-c", script, f"{support.REPO_ROOT}/server", db_path],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(out["overshoot_tokens"], 90)
        self.assertAlmostEqual(out["overshoot_cost_usd"], 0.00019, places=10)
        self.assertEqual(out["released_tokens"], 0)
        self.assertEqual(out["monthly_tokens"], 100)
        self.assertAlmostEqual(out["monthly_cost"], 0.0002, places=10)
        self.assertEqual(out["audit_count"], 1)
        self.assertIn("req_test", out["audit_detail"])
        self.assertEqual(out["inflight_left"], 0)


if __name__ == "__main__":
    unittest.main()
