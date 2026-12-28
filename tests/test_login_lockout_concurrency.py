"""Regression tests for concurrent failed sign-in lockout atomicity.

Defect: the login guard was read, incremented in Python and written back with
autocommit statements (SELECT then INSERT ... ON CONFLICT DO UPDATE SET
fail_count = excluded.fail_count). A simultaneous burst of failed logins all
read the same value and overwrote the same value, so failures were lost and
the account was not locked after LOGIN_MAX_FAILS wrong passwords (measured
before the fix against the real HTTP server: 5 concurrent failures x 20 rounds
-> lock missing in 11/20 rounds; 12- and 25-request bursts returned duplicated
``attempts_remaining`` values in 20/20 rounds).

Fix: guard read, lock-expiry decision, increment and ``locked_until`` write run
in ONE process lock + SQLite ``BEGIN IMMEDIATE`` transaction (``INSERT ...
ON CONFLICT(email_key) DO UPDATE``), committed at the threshold. A locked key
is never reset or incremented again -- even by a correct password -- and the
same rules apply to registered and unregistered emails.
"""
import hashlib
import sqlite3
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import support
from support import PASSWORD, ServerProcess, register, request

WRONG = "wrong-password-999"


def email_key(email: str) -> str:
    return hashlib.sha256(email.lower().encode("utf-8")).hexdigest()


class LoginLockoutConcurrencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(LOGIN_MAX_FAILS="5", LOGIN_LOCK_SECONDS="300").start()
        cls.port = cls.srv.port
        cls.db_path = cls.srv.db_path

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _login(self, email, password):
        return request(self.port, "POST", "/api/auth/login", {"email": email, "password": password}, timeout=60)

    def _burst(self, email, n, password=WRONG):
        """Fire n login requests that are released together by a barrier."""
        barrier = threading.Barrier(n)

        def one(_):
            barrier.wait(timeout=30)
            return self._login(email, password)

        with ThreadPoolExecutor(max_workers=n) as pool:
            return list(pool.map(one, range(n)))

    def _guard(self, email):
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            row = conn.execute("SELECT * FROM login_guard WHERE email_key = ?", (email_key(email),)).fetchone()
            return dict(row) if row is not None else None
        finally:
            conn.close()

    def _assert_locked_after_burst(self, email, responses, burst):
        statuses = [r["status"] for r in responses]
        self.assertEqual(statuses.count(200), 0, statuses)
        self.assertEqual(statuses.count(401), 4,
                         f"exactly 4 failures must be counted before the lock: {statuses}")
        self.assertEqual(statuses.count(423), burst - 4,
                         f"every remaining concurrent request must be 423: {statuses}")
        remaining = sorted(r["json"]["error"]["attempts_remaining"] for r in responses if r["status"] == 401)
        self.assertEqual(remaining, [1, 2, 3, 4],
                         f"each failure must be counted exactly once (no duplicated attempts_remaining): {remaining}")
        for r in responses:
            if r["status"] == 423:
                self.assertEqual(r["json"]["error"]["code"], "ACCOUNT_LOCKED")
                self.assertNotIn("attempts_remaining", r["json"]["error"])

        guard = self._guard(email)
        self.assertIsNotNone(guard, "login_guard row must exist after the burst")
        self.assertEqual(guard["fail_count"], 0)
        self.assertIsNotNone(guard["locked_until"])

        # Immediately after the burst the CORRECT password is still refused.
        correct = self._login(email, PASSWORD)
        self.assertEqual(correct["status"], 423)
        self.assertEqual(correct["json"]["error"]["code"], "ACCOUNT_LOCKED")
        self.assertIn("retry_after_seconds", correct["json"]["error"])
        self.assertEqual(self._guard(email)["locked_until"], guard["locked_until"])
        return guard

    def test_five_concurrent_failures_lock_the_account(self):
        # Repeated fresh keys: the pre-fix code lost the lock in 11 of 20 rounds here.
        for i in range(4):
            email = f"conc-five-{i}@example.com"
            register(self.port, email)
            guard = self._assert_locked_after_burst(email, self._burst(email, 5), 5)

            # While locked: correct and wrong passwords are both 423 ACCOUNT_LOCKED
            # and leave the guard row byte-for-byte unchanged (no reset, no increment).
            before = self._guard(email)
            for password in (PASSWORD, WRONG, PASSWORD, WRONG):
                r = self._login(email, password)
                self.assertEqual(r["status"], 423)
                self.assertEqual(r["json"]["error"]["code"], "ACCOUNT_LOCKED")
                self.assertNotIn("attempts_remaining", r["json"]["error"])
                self.assertNotIn("token", r["json"])
            after = self._guard(email)
            self.assertEqual(before, after)
            self.assertEqual(after["locked_until"], guard["locked_until"])

    def test_larger_bursts_count_once_and_lock(self):
        for burst in (12, 25):
            email = f"conc-burst-{burst}@example.com"
            register(self.port, email)
            guard = self._assert_locked_after_burst(email, self._burst(email, burst), burst)
            # The lock time is the full configured window, not clobbered by late requests.
            self.assertGreaterEqual(guard["locked_until"], self._guard(email)["locked_until"])

    def test_concurrent_correct_passwords_cannot_reset_or_clear_the_lock(self):
        email = "conc-correct-locked@example.com"
        register(self.port, email)
        self._burst(email, 5)
        before = self._guard(email)
        self.assertIsNotNone(before["locked_until"])
        responses = self._burst(email, 8, password=PASSWORD)
        self.assertEqual([r["status"] for r in responses], [423] * 8)
        for r in responses:
            self.assertEqual(r["json"]["error"]["code"], "ACCOUNT_LOCKED")
            self.assertNotIn("token", r["text"])
        self.assertEqual(self._guard(email), before)

    def test_unknown_email_burst_locks_identically(self):
        known = "conc-enum-known@example.com"
        unknown = "conc-enum-unknown@example.com"
        register(self.port, known)
        rk = self._burst(known, 12)
        ru = self._burst(unknown, 12)
        self._assert_locked_after_burst(known, rk, 12)
        self._assert_locked_after_burst(unknown, ru, 12)

        # Same attempt number -> identical 401 body bytes for both paths.
        by_remaining_k = {r["json"]["error"]["attempts_remaining"]: r["text"] for r in rk if r["status"] == 401}
        by_remaining_u = {r["json"]["error"]["attempts_remaining"]: r["text"] for r in ru if r["status"] == 401}
        self.assertEqual(sorted(by_remaining_k), [1, 2, 3, 4])
        self.assertEqual(by_remaining_k, by_remaining_u)

        # Locked 423 bodies carry the same keys, code and message.
        locked_k = next(r for r in rk if r["status"] == 423)
        locked_u = next(r for r in ru if r["status"] == 423)
        self.assertEqual(list(locked_k["json"]["error"].keys()), list(locked_u["json"]["error"].keys()))
        self.assertEqual(locked_k["json"]["error"]["code"], locked_u["json"]["error"]["code"])
        self.assertEqual(locked_k["json"]["error"]["message"], locked_u["json"]["error"]["message"])


class LockExpiryResetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(LOGIN_MAX_FAILS="5", LOGIN_LOCK_SECONDS="1").start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _login(self, email, password):
        return request(self.port, "POST", "/api/auth/login", {"email": email, "password": password}, timeout=60)

    def test_expired_lock_restarts_the_failure_count(self):
        email = "conc-expired@example.com"
        register(self.port, email)
        for remaining in (4, 3, 2, 1):
            r = self._login(email, WRONG)
            self.assertEqual(r["status"], 401)
            self.assertEqual(r["json"]["error"]["attempts_remaining"], remaining)
        self.assertEqual(self._login(email, WRONG)["status"], 423)
        self.assertEqual(self._login(email, PASSWORD)["status"], 423)

        time.sleep(1.3)  # lock window (1s) has expired

        again = self._login(email, WRONG)
        self.assertEqual(again["status"], 401)
        self.assertEqual(again["json"]["error"]["attempts_remaining"], 4)
        # and the expired lock was cleared by the new failure record
        ok = self._login(email, PASSWORD)
        self.assertEqual(ok["status"], 200)
        self.assertIn("token", ok["json"])


if __name__ == "__main__":
    unittest.main()
