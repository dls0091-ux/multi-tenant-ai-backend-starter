"""Regression tests for account enumeration through the sign-in endpoint.

Defect: a registered email with a wrong password returned 401 with an extra
``attempts_remaining`` field and turned into 423 ACCOUNT_LOCKED after 5
failures, while an unregistered email always returned a plain 401 -- so the
response revealed whether an account exists.

Fix: both paths share one failure accounting table (``login_guard``, keyed by a
SHA-256 digest of the normalized email), one PBKDF2 verification (a dummy hash
is checked for unknown emails) and one set of response builders. Status,
code, message, body keys and raw response bytes are identical for the same
attempt number, and lockout behaves the same for either email.
"""
import time
import unittest

import support
from support import PASSWORD, ServerProcess, register, request


class LoginEnumerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(
            ADMIN_API_KEY=support.ADMIN_KEY,
            LOGIN_MAX_FAILS="5",
            LOGIN_LOCK_SECONDS="300",
        ).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _login(self, email, password):
        return request(self.port, "POST", "/api/auth/login", {"email": email, "password": password})

    def _assert_same_failure(self, a, b, label):
        self.assertEqual(a["status"], b["status"], f"{label}: status {a} vs {b}")
        self.assertEqual(a["text"], b["text"], f"{label}: body bytes differ\n{a['text']}\n{b['text']}")
        self.assertEqual(a["json"]["error"]["code"], b["json"]["error"]["code"])
        self.assertEqual(a["json"]["error"]["message"], b["json"]["error"]["message"])
        self.assertEqual(list(a["json"]["error"].keys()), list(b["json"]["error"].keys()))
        self.assertEqual(a["headers"].get("content-type"), b["headers"].get("content-type"))
        self.assertEqual(a["headers"].get("content-length"), b["headers"].get("content-length"))

    def test_wrong_password_and_unknown_email_are_byte_identical_through_lockout(self):
        register(self.port, "enum-known@example.com")
        known, unknown = "enum-known@example.com", "enum-nonexistent@example.com"

        # Attempts 1..4: 401 INVALID_CREDENTIALS with identical bodies
        # (including attempts_remaining 4,3,2,1) for registered and unregistered emails.
        for attempt, expected_remaining in zip(range(1, 5), (4, 3, 2, 1)):
            rk = self._login(known, "wrong-password")
            ru = self._login(unknown, "wrong-password")
            self.assertEqual(rk["status"], 401)
            self.assertEqual(ru["status"], 401)
            self.assertEqual(rk["json"]["error"]["code"], "INVALID_CREDENTIALS")
            self.assertEqual(rk["json"]["error"]["attempts_remaining"], expected_remaining)
            self.assertEqual(ru["json"]["error"]["attempts_remaining"], expected_remaining)
            self._assert_same_failure(rk, ru, f"attempt {attempt}")
            self.assertNotIn("account", rk["text"].lower())
            self.assertNotIn("account", ru["text"].lower())

        # Attempt 5: both lock with the same 423 ACCOUNT_LOCKED body.
        lk = self._login(known, "wrong-password")
        lu = self._login(unknown, "wrong-password")
        self.assertEqual(lk["status"], 423)
        self.assertEqual(lu["status"], 423)
        self.assertEqual(lk["json"]["error"]["code"], "ACCOUNT_LOCKED")
        self.assertEqual(lk["json"]["error"]["retry_after_seconds"], 300)
        self._assert_same_failure(lk, lu, "attempt 5 (lock)")

        # While locked: correct password on the registered account -> same lock
        # response as the unknown email (no way to tell the account exists).
        correct_locked = self._login(known, PASSWORD)
        unknown_locked = self._login(unknown, "anything")
        self.assertEqual(correct_locked["status"], 423)
        self.assertEqual(unknown_locked["status"], 423)
        self.assertEqual(correct_locked["json"]["error"]["code"], "ACCOUNT_LOCKED")
        self.assertEqual(unknown_locked["json"]["error"]["code"], "ACCOUNT_LOCKED")
        self.assertEqual(correct_locked["json"]["error"]["message"],
                         unknown_locked["json"]["error"]["message"])
        self.assertEqual(list(correct_locked["json"]["error"].keys()),
                         list(unknown_locked["json"]["error"].keys()))
        self.assertNotIn("attempts_remaining", correct_locked["json"]["error"])

    def test_unknown_email_also_gets_the_same_pbkdf2_work(self):
        register(self.port, "enum-timing@example.com")
        known = self._login("enum-timing@example.com", "wrong-password")
        unknown = self._login("enum-timing-ghost@example.com", "wrong-password")
        self.assertEqual(known["status"], 401)
        self.assertEqual(unknown["status"], 401)
        self._assert_same_failure(known, unknown, "timing pair")

        # Both paths run PBKDF2-HMAC-SHA256 (120k iterations); a plain "not found"
        # shortcut would answer in well under a millisecond.
        email = "enum-timing-ghost2@example.com"
        t0 = time.perf_counter()
        r = self._login(email, "wrong-password")
        elapsed = time.perf_counter() - t0
        self.assertEqual(r["status"], 401)
        self.assertGreater(elapsed, 0.005, f"unknown-email failure answered too fast ({elapsed:.4f}s)")

    def test_lockout_is_per_email_and_does_not_block_other_accounts(self):
        register(self.port, "enum-victim@example.com")
        register(self.port, "enum-other@example.com")
        for _ in range(5):
            self._login("enum-ghost@example.com", "wrong-password")
        locked = self._login("enum-ghost@example.com", "wrong-password")
        self.assertEqual(locked["status"], 423)
        # An unrelated account can still sign in normally.
        ok = self._login("enum-other@example.com", PASSWORD)
        self.assertEqual(ok["status"], 200)
        self.assertIn("token", ok["json"])
        # And the victim's account was never locked by the ghost email's attempts.
        victim = self._login("enum-victim@example.com", PASSWORD)
        self.assertEqual(victim["status"], 200)

    def test_successful_login_clears_the_failure_counter(self):
        register(self.port, "enum-reset@example.com")
        for expected in (4, 3):
            r = self._login("enum-reset@example.com", "wrong-password")
            self.assertEqual(r["json"]["error"]["attempts_remaining"], expected)
        ok = self._login("enum-reset@example.com", PASSWORD)
        self.assertEqual(ok["status"], 200)
        after = self._login("enum-reset@example.com", "wrong-password")
        self.assertEqual(after["status"], 401)
        self.assertEqual(after["json"]["error"]["attempts_remaining"], 4)


if __name__ == "__main__":
    unittest.main()
