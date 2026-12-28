"""Authentication: register / login / logout, token handling, lockout, expiry."""
import time
import unittest

import support
from support import PASSWORD, ServerProcess, login, request


class AuthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(ADMIN_API_KEY=support.ADMIN_KEY).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_register_login_me_logout(self):
        reg = request(self.port, "POST", "/api/auth/register",
                      {"email": "alice@example.com", "display_name": "Alice", "password": PASSWORD})
        self.assertEqual(reg["status"], 201)
        user = reg["json"]["user"]
        self.assertEqual(user["email"], "alice@example.com")
        self.assertEqual(user["display_name"], "Alice")
        for leaked in ("password", "salt", "hash"):
            self.assertNotIn(leaked, reg["text"].lower())

        bad = request(self.port, "POST", "/api/auth/login",
                      {"email": "alice@example.com", "password": "wrong-password"})
        self.assertEqual(bad["status"], 401)
        self.assertEqual(bad["json"]["error"]["code"], "INVALID_CREDENTIALS")

        ok = request(self.port, "POST", "/api/auth/login", {"email": "ALICE@example.com", "password": PASSWORD})
        self.assertEqual(ok["status"], 200)
        token = ok["json"]["token"]
        self.assertEqual(ok["json"]["token_type"], "Bearer")
        self.assertIsNone(ok["json"]["team"])

        me = request(self.port, "GET", "/api/me", token=token)
        self.assertEqual(me["status"], 200)
        self.assertEqual(me["json"]["user"]["id"], user["id"])
        self.assertIsNone(me["json"]["team_id"])

        out = request(self.port, "POST", "/api/auth/logout", {}, token=token)
        self.assertEqual(out["status"], 200)
        self.assertTrue(out["json"]["ok"])

        after = request(self.port, "GET", "/api/me", token=token)
        self.assertEqual(after["status"], 401)
        self.assertEqual(after["json"]["error"]["code"], "UNAUTHENTICATED")

    def test_duplicate_email_is_409(self):
        support.register(self.port, "dup@example.com")
        again = request(self.port, "POST", "/api/auth/register",
                        {"email": "dup@example.com", "display_name": "Dup", "password": PASSWORD})
        self.assertEqual(again["status"], 409)
        self.assertEqual(again["json"]["error"]["code"], "EMAIL_TAKEN")

    def test_register_validation(self):
        short = request(self.port, "POST", "/api/auth/register",
                        {"email": "short@example.com", "display_name": "S", "password": "1234567"})
        self.assertEqual(short["status"], 400)
        self.assertEqual(short["json"]["error"]["code"], "VALIDATION")

        bad_email = request(self.port, "POST", "/api/auth/register",
                            {"email": "not-an-email", "display_name": "S", "password": PASSWORD})
        self.assertEqual(bad_email["status"], 400)

        no_name = request(self.port, "POST", "/api/auth/register",
                          {"email": "noname@example.com", "display_name": "   ", "password": PASSWORD})
        self.assertEqual(no_name["status"], 400)

    def test_privilege_fields_in_registration_are_ignored(self):
        reg = request(self.port, "POST", "/api/auth/register",
                      {"email": "sneaky@example.com", "display_name": "Sneaky", "password": PASSWORD,
                       "role": "admin", "is_admin": True, "team_id": 1})
        self.assertEqual(reg["status"], 201)
        self.assertNotIn("role", reg["json"]["user"])
        self.assertNotIn("is_admin", reg["json"]["user"])
        token = login(self.port, "sneaky@example.com")["token"]
        self.assertIsNone(login(self.port, "sneaky@example.com")["team"])
        blocked = request(self.port, "GET", "/api/admin/teams", token=token)
        self.assertEqual(blocked["status"], 401)
        self.assertEqual(blocked["json"]["error"]["code"], "ADMIN_AUTH_REQUIRED")

    def test_missing_and_malformed_tokens(self):
        missing = request(self.port, "GET", "/api/me")
        self.assertEqual(missing["status"], 401)
        garbage = request(self.port, "GET", "/api/me", token="not-a-real-token")
        self.assertEqual(garbage["status"], 401)
        self.assertEqual(garbage["json"]["error"]["code"], "UNAUTHENTICATED")
        basic = request(self.port, "GET", "/api/me", headers={"Authorization": "Basic abcdef"})
        self.assertEqual(basic["status"], 401)

    def test_login_lockout_after_repeated_failures(self):
        support.register(self.port, "locked@example.com")
        expected_remaining = [4, 3, 2, 1]
        for remaining in expected_remaining:
            r = request(self.port, "POST", "/api/auth/login",
                        {"email": "locked@example.com", "password": "wrong-password"})
            self.assertEqual(r["status"], 401)
            self.assertEqual(r["json"]["error"]["attempts_remaining"], remaining)
        fifth = request(self.port, "POST", "/api/auth/login",
                        {"email": "locked@example.com", "password": "wrong-password"})
        self.assertEqual(fifth["status"], 423)
        self.assertEqual(fifth["json"]["error"]["code"], "ACCOUNT_LOCKED")
        self.assertIn("retry_after_seconds", fifth["json"]["error"])

        # Even the correct password is refused while the account is locked.
        blocked = request(self.port, "POST", "/api/auth/login",
                          {"email": "locked@example.com", "password": PASSWORD})
        self.assertEqual(blocked["status"], 423)

    def test_unknown_email_and_password_are_indistinguishable(self):
        support.register(self.port, "known@example.com")
        unknown = request(self.port, "POST", "/api/auth/login",
                          {"email": "ghost@example.com", "password": PASSWORD})
        wrong = request(self.port, "POST", "/api/auth/login",
                        {"email": "known@example.com", "password": "wrong-password"})
        self.assertEqual(unknown["status"], wrong["status"])
        self.assertEqual(unknown["json"]["error"]["code"], wrong["json"]["error"]["code"])


class SessionExpiryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(SESSION_TTL_SECONDS=1).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_token_expires(self):
        support.register(self.port, "expiring@example.com")
        token = login(self.port, "expiring@example.com")["token"]
        self.assertEqual(request(self.port, "GET", "/api/me", token=token)["status"], 200)
        time.sleep(1.4)
        expired = request(self.port, "GET", "/api/me", token=token)
        self.assertEqual(expired["status"], 401)
        self.assertEqual(expired["json"]["error"]["code"], "TOKEN_EXPIRED")


if __name__ == "__main__":
    unittest.main()
