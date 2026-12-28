"""Quota limits: daily requests, monthly tokens, monthly spend cap, concurrency,
release on provider failure, admin limit management."""
import threading
import time
import unittest

import support
from support import ServerProcess, admin_request, login, new_user_with_team, register, request


class QuotaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(
            ADMIN_API_KEY=support.ADMIN_KEY,
            AI_PROVIDER_TIMEOUT_SECONDS="0.3",
            MOCK_AI_SLOW_RESPONSE_MS="700",
        ).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _team(self):
        email = f"quota-{self._testMethodName}@example.com"
        return new_user_with_team(self.port, email, f"Team {self._testMethodName}")

    def _set_limits(self, team_id, **limits):
        r = admin_request(self.port, "PATCH", f"/api/admin/teams/{team_id}/limits", limits)
        self.assertEqual(r["status"], 200, r)
        return r["json"]["limits"]

    def _chat(self, token, prompt="hello there", **extra):
        body = {"prompt": prompt, **extra}
        return request(self.port, "POST", "/api/ai/chat", body, token=token)

    def _usage(self, token):
        r = request(self.port, "GET", "/api/usage", token=token)
        self.assertEqual(r["status"], 200)
        return r["json"]["quota"]

    def test_daily_request_limit_returns_429(self):
        team = self._team()
        limits = self._set_limits(team["team_id"], daily_requests=3)
        self.assertEqual(limits["daily_requests"], 3)

        for expected_used in (1, 2, 3):
            r = self._chat(team["token"])
            self.assertEqual(r["status"], 200)
            self.assertTrue(r["json"]["mock"])
            self.assertEqual(r["json"]["mode"], "mock")
            self.assertEqual(r["json"]["quota"]["daily_requests"]["used"], expected_used)

        blocked = self._chat(team["token"])
        self.assertEqual(blocked["status"], 429)
        err = blocked["json"]["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "daily_requests")
        self.assertEqual(err["limit"], 3)
        self.assertEqual(err["used"], 3)
        self.assertIn("reset_at", err)

        usage = self._usage(team["token"])
        self.assertEqual(usage["daily_requests"]["used"], 3)
        self.assertEqual(usage["daily_requests"]["remaining"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

    def test_monthly_token_limit_returns_429(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_tokens=60)

        # prompt "x"*240 = 60 prompt tokens; with the default output cap (120) the
        # worst-case estimate is 180 tokens > 60, so the request is denied BEFORE
        # the provider is called and nothing is used (pre-reservation).
        blocked = self._chat(team["token"], prompt="x" * 240)
        self.assertEqual(blocked["status"], 429)
        err = blocked["json"]["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "monthly_tokens")
        self.assertEqual(err["limit"], 60)
        self.assertEqual(err["used"], 0)
        self.assertEqual(err["reserved"], 0)
        self.assertEqual(err["requested"], 180)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], 0)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 60)
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

        # A small request whose worst-case estimate fits (1 + 16 = 17 <= 60) succeeds,
        # and only the actual usage is charged (17 tokens).
        ok = self._chat(team["token"], prompt="hi", max_tokens=16)
        self.assertEqual(ok["status"], 200)
        actual = ok["json"]["usage"]["total_tokens"]
        self.assertEqual(actual, 17)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_tokens"]["used"], actual)
        self.assertEqual(usage["monthly_tokens"]["reserved"], 0)
        self.assertEqual(usage["monthly_tokens"]["remaining"], 60 - actual)

        # Any request whose estimate no longer fits is blocked and changes nothing.
        blocked = self._chat(team["token"], prompt="more", max_tokens=256)
        self.assertEqual(blocked["status"], 429)
        self.assertEqual(blocked["json"]["error"]["scope"], "monthly_tokens")
        self.assertEqual(blocked["json"]["error"]["used"], actual)
        self.assertEqual(self._usage(team["token"])["monthly_tokens"]["used"], actual)

    def test_monthly_spend_cap_returns_429(self):
        team = self._team()
        self._set_limits(team["team_id"], monthly_spend_cap_usd=0.00001)

        # Estimate for "hello there" (3 input + 120 output tokens) is $0.0001815,
        # far above the $0.00001 cap -> blocked before the provider call.
        blocked = self._chat(team["token"], prompt="hello there")
        self.assertEqual(blocked["status"], 429)
        err = blocked["json"]["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "monthly_spend")
        self.assertEqual(err["limit"], 0.00001)
        self.assertEqual(err["used"], 0)
        self.assertEqual(err["reserved"], 0)
        self.assertAlmostEqual(err["requested"], 0.0001815, places=10)
        usage = self._usage(team["token"])
        self.assertEqual(usage["monthly_spend_usd"]["used"], 0)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertEqual(usage["daily_requests"]["used"], 0)

        # A cap that covers the estimate (19 tokens = $0.0000255) lets the call through;
        # the actual cost is charged and the unused reservation is released.
        self._set_limits(team["team_id"], monthly_spend_cap_usd=0.00005)
        ok = self._chat(team["token"], prompt="hello there", max_tokens=16)
        self.assertEqual(ok["status"], 200)
        cost = ok["json"]["usage"]["cost_usd"]
        self.assertAlmostEqual(cost, 0.0000255, places=10)
        usage = self._usage(team["token"])
        self.assertAlmostEqual(usage["monthly_spend_usd"]["used"], cost, places=10)
        self.assertEqual(usage["monthly_spend_usd"]["reserved"], 0)
        self.assertAlmostEqual(usage["monthly_spend_usd"]["remaining"], 0.00005 - cost, places=10)

        # The next request's estimate (0.0000255) exceeds the remaining cap -> 429.
        blocked = self._chat(team["token"], prompt="hello again", max_tokens=16)
        self.assertEqual(blocked["status"], 429)
        self.assertEqual(blocked["json"]["error"]["scope"], "monthly_spend")
        self.assertEqual(blocked["json"]["error"]["limit"], 0.00005)
        self.assertAlmostEqual(self._usage(team["token"])["monthly_spend_usd"]["used"], cost, places=10)

    def test_provider_error_and_timeout_release_the_reserved_request(self):
        team = self._team()
        self._set_limits(team["team_id"], daily_requests=2)

        err = self._chat(team["token"], simulate="error")
        self.assertEqual(err["status"], 502)
        self.assertEqual(err["json"]["error"]["code"], "AI_PROVIDER_ERROR")
        self.assertIn("request_id", err["json"]["error"])
        usage = self._usage(team["token"])
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

        timeout = self._chat(team["token"], simulate="timeout")
        self.assertEqual(timeout["status"], 504)
        self.assertEqual(timeout["json"]["error"]["code"], "AI_TIMEOUT")
        usage = self._usage(team["token"])
        self.assertEqual(usage["daily_requests"]["used"], 0)
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)

        # The two allowed requests are still available after the failed calls.
        self.assertEqual(self._chat(team["token"])["status"], 200)
        self.assertEqual(self._chat(team["token"])["status"], 200)
        self.assertEqual(self._chat(team["token"])["status"], 429)

    def test_concurrent_request_limit_returns_429(self):
        team = self._team()
        self._set_limits(team["team_id"], max_concurrent_requests=1, daily_requests=100)

        holder = {}

        def slow_call():
            holder["response"] = self._chat(team["token"], prompt="slow", simulate="slow")

        worker = threading.Thread(target=slow_call)
        worker.start()

        in_flight = 0
        deadline = time.time() + 3
        while time.time() < deadline:
            in_flight = self._usage(team["token"])["concurrent_requests"]["in_flight"]
            if in_flight == 1:
                break
            time.sleep(0.02)
        self.assertEqual(in_flight, 1, "slow request never became in-flight")

        blocked = self._chat(team["token"], prompt="too many at once")
        self.assertEqual(blocked["status"], 429)
        err = blocked["json"]["error"]
        self.assertEqual(err["code"], "QUOTA_EXCEEDED")
        self.assertEqual(err["scope"], "concurrent_requests")
        self.assertEqual(err["limit"], 1)
        self.assertEqual(err["used"], 1)
        self.assertIsNone(err["reset_at"])

        worker.join(timeout=5)
        self.assertEqual(holder["response"]["status"], 200)

        usage = self._usage(team["token"])
        self.assertEqual(usage["concurrent_requests"]["in_flight"], 0)
        # The 429 answer did not reserve a slot, so only the slow request was counted.
        self.assertEqual(usage["daily_requests"]["used"], 1)
        self.assertEqual(self._chat(team["token"])["status"], 200)

    def test_admin_limit_validation_and_unknown_team(self):
        team = self._team()
        tid = team["team_id"]
        self.assertEqual(admin_request(self.port, "PATCH", f"/api/admin/teams/{tid}/limits",
                                       {"daily_requests": 0})["status"], 400)
        self.assertEqual(admin_request(self.port, "PATCH", f"/api/admin/teams/{tid}/limits",
                                       {"monthly_spend_cap_usd": "cheap"})["status"], 400)
        self.assertEqual(admin_request(self.port, "PATCH", f"/api/admin/teams/{tid}/limits",
                                       {"max_concurrent_requests": 0})["status"], 400)
        self.assertEqual(admin_request(self.port, "PATCH", f"/api/admin/teams/{tid}/limits",
                                       {})["status"], 400)
        self.assertEqual(admin_request(self.port, "PATCH", "/api/admin/teams/999999/limits",
                                       {"daily_requests": 10})["status"], 404)
        self.assertEqual(admin_request(self.port, "GET", "/api/admin/teams/999999/usage")["status"], 404)

        ok = admin_request(self.port, "PATCH", f"/api/admin/teams/{tid}/limits",
                           {"daily_requests": 7, "monthly_tokens": 5000, "monthly_spend_cap_usd": 1.5,
                            "max_concurrent_requests": 2})
        self.assertEqual(ok["status"], 200)
        self.assertEqual(ok["json"]["limits"], {"team_id": tid, "daily_requests": 7, "monthly_tokens": 5000,
                                                 "monthly_spend_cap_usd": 1.5, "max_concurrent_requests": 2})

        admin_usage = admin_request(self.port, "GET", f"/api/admin/teams/{tid}/usage")
        self.assertEqual(admin_usage["status"], 200)
        self.assertEqual(admin_usage["json"]["quota"]["daily_requests"]["limit"], 7)

        teams_list = admin_request(self.port, "GET", "/api/admin/teams")
        self.assertEqual(teams_list["status"], 200)
        self.assertTrue(any(t["id"] == tid for t in teams_list["json"]["teams"]))

    def test_admin_api_auth(self):
        self.assertEqual(request(self.port, "GET", "/api/admin/teams")["status"], 401)
        self.assertEqual(admin_request(self.port, "GET", "/api/admin/teams", key="nope")["status"], 401)
        self.assertEqual(request(self.port, "GET", "/api/admin/ai-calls",
                                 headers={"X-Admin-Key": ""})["status"], 401)
        self.assertEqual(admin_request(self.port, "GET", "/api/admin/ai-calls")["status"], 200)


class AdminDisabledTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess().start()  # no ADMIN_API_KEY
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_admin_api_disabled_without_key(self):
        r = request(self.port, "GET", "/api/admin/teams", headers={"X-Admin-Key": "anything"})
        self.assertEqual(r["status"], 403)
        self.assertEqual(r["json"]["error"]["code"], "ADMIN_DISABLED")


if __name__ == "__main__":
    unittest.main()
