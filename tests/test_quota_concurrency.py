"""Atomic quota reservation under a concurrent burst.

25 simultaneous requests against a daily limit of 5 must produce exactly 5
successes and 20 quota errors -- no overshoot. Likewise, 8 simultaneous slow
requests against a concurrency limit of 3 must produce exactly 3 successes.
"""
import threading
import unittest

import support
from support import ServerProcess, admin_request, new_user_with_team, request


class QuotaConcurrencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(
            ADMIN_API_KEY=support.ADMIN_KEY,
            MOCK_AI_SLOW_RESPONSE_MS="500",
        ).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _team(self):
        return new_user_with_team(self.port, f"burst-{self._testMethodName}@example.com",
                                  f"Burst {self._testMethodName}")

    def _set_limits(self, team_id, **limits):
        r = admin_request(self.port, "PATCH", f"/api/admin/teams/{team_id}/limits", limits)
        self.assertEqual(r["status"], 200, r)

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

    def test_daily_quota_is_atomic_under_burst(self):
        team = self._team()
        self._set_limits(team["team_id"], daily_requests=5, max_concurrent_requests=50)

        results = self._burst(25, lambda i: request(
            self.port, "POST", "/api/ai/chat", {"prompt": f"burst request {i}"}, token=team["token"]))

        ok = [r for r in results if r["status"] == 200]
        blocked = [r for r in results if r["status"] == 429]
        self.assertEqual(len(ok), 5, f"expected exactly 5 successes, got {len(ok)}")
        self.assertEqual(len(blocked), 20)
        for r in blocked:
            self.assertEqual(r["json"]["error"]["scope"], "daily_requests")

        usage = request(self.port, "GET", "/api/usage", token=team["token"])["json"]["quota"]
        self.assertEqual(usage["daily_requests"]["used"], 5)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

        calls = admin_request(self.port, "GET", "/api/admin/ai-calls?limit=200")["json"]["ai_calls"]
        ok_calls = [c for c in calls if c["team_id"] == team["team_id"] and c["status"] == "ok"]
        self.assertEqual(len(ok_calls), 5)

    def test_concurrency_limit_is_atomic_under_burst(self):
        team = self._team()
        self._set_limits(team["team_id"], max_concurrent_requests=3, daily_requests=100)

        results = self._burst(8, lambda i: request(
            self.port, "POST", "/api/ai/chat", {"prompt": f"slow request {i}", "simulate": "slow"},
            token=team["token"]))

        ok = [r for r in results if r["status"] == 200]
        blocked = [r for r in results if r["status"] == 429]
        self.assertEqual(len(ok), 3, f"expected exactly 3 successes, got {len(ok)}")
        self.assertEqual(len(blocked), 5)
        for r in blocked:
            self.assertEqual(r["json"]["error"]["scope"], "concurrent_requests")

        usage = request(self.port, "GET", "/api/usage", token=team["token"])["json"]["quota"]
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)
        self.assertEqual(usage["daily_requests"]["used"], 3)

        follow_up = request(self.port, "POST", "/api/ai/chat", {"prompt": "after burst"}, token=team["token"])
        self.assertEqual(follow_up["status"], 200)


if __name__ == "__main__":
    unittest.main()
