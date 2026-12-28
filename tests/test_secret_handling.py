"""Server-side secret handling: the AI provider key configured through the
environment must never appear in any response body or header, and responses
carry the expected hardening headers."""
import secrets
import unittest

import support
from support import ServerProcess, admin_request, login, register, request, sse_request


class SecretHandlingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Generated at runtime so no credential-shaped literal lives in the repo.
        cls.provider_key = "provider-" + secrets.token_hex(24)
        cls.srv = ServerProcess(
            ADMIN_API_KEY=support.ADMIN_KEY,
            AI_PROVIDER_API_KEY=cls.provider_key,
        ).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _assert_no_secret(self, response):
        self.assertNotIn(self.provider_key, response["text"])
        for value in response["headers"].values():
            self.assertNotIn(self.provider_key, value)

    def test_provider_key_never_leaves_the_server(self):
        seen = []
        seen.append(request(self.port, "GET", "/healthz"))
        seen.append(request(self.port, "GET", "/api/config"))

        register(self.port, "secret@example.com", "Secret Tester")
        session = login(self.port, "secret@example.com")
        token = session["token"]
        seen.append({"status": 200, "text": str(session), "headers": {}})

        team = request(self.port, "POST", "/api/teams", {"name": "Secret Team"}, token=token)
        seen.append(team)
        team_id = team["json"]["team"]["id"]

        seen.append(request(self.port, "POST", "/api/notes", {"title": "note", "body": "body"}, token=token))
        seen.append(request(self.port, "GET", "/api/notes", token=token))
        seen.append(request(self.port, "POST", "/api/ai/chat", {"prompt": "hello key"}, token=token))
        seen.append(request(self.port, "POST", "/api/ai/chat", {"prompt": "hello", "simulate": "error"},
                            token=token))
        seen.append(request(self.port, "GET", "/api/usage", token=token))
        seen.append(request(self.port, "GET", "/api/me", token=token))

        status, events, raw = sse_request(self.port, "/api/ai/chat/stream", {"prompt": "stream"}, token=token)
        self.assertEqual(status, 200)
        seen.append({"status": status, "text": raw, "headers": {}})
        status, events, raw = sse_request(self.port, "/api/ai/chat/stream",
                                          {"prompt": "stream", "simulate": "error"}, token=token)
        seen.append({"status": status, "text": raw, "headers": {}})

        seen.append(admin_request(self.port, "GET", "/api/admin/teams"))
        seen.append(admin_request(self.port, "GET", f"/api/admin/teams/{team_id}/usage"))
        seen.append(admin_request(self.port, "GET", "/api/admin/audit?limit=100"))
        seen.append(admin_request(self.port, "GET", "/api/admin/ai-calls?limit=100"))

        for response in seen:
            self._assert_no_secret(response)

        config = request(self.port, "GET", "/api/config")["json"]
        self.assertTrue(config["ai_key_server_side"])
        self.assertFalse(config["ai_key_in_responses"])
        self.assertTrue(config["ai_key_configured"])
        self.assertTrue(config["mock"])
        self.assertEqual(config["ai_mode"], "mock")
        self.assertNotIn("api_key", config)

        health = request(self.port, "GET", "/healthz")["json"]
        self.assertTrue(health["ok"])
        self.assertTrue(health["ai_key_configured"])
        self.assertNotIn("api_key", health)

    def test_responses_do_not_echo_passwords_or_admin_key(self):
        reg = request(self.port, "POST", "/api/auth/register",
                      {"email": "echo@example.com", "display_name": "Echo", "password": support.PASSWORD})
        self.assertEqual(reg["status"], 201)
        self.assertNotIn(support.PASSWORD, reg["text"])
        login_r = request(self.port, "POST", "/api/auth/login",
                          {"email": "echo@example.com", "password": support.PASSWORD})
        self.assertNotIn(support.PASSWORD, login_r["text"])
        admin = admin_request(self.port, "GET", "/api/admin/teams")
        self.assertNotIn(support.ADMIN_KEY, admin["text"])

    def test_security_headers_on_api_responses(self):
        for path in ("/healthz", "/api/config"):
            r = request(self.port, "GET", path)
            self.assertEqual(r["status"], 200)
            self.assertEqual(r["headers"].get("cache-control"), "no-store")
            self.assertEqual(r["headers"].get("x-content-type-options"), "nosniff")
            self.assertEqual(r["headers"].get("referrer-policy"), "no-referrer")
            self.assertEqual(r["headers"].get("x-frame-options"), "DENY")
        err = request(self.port, "GET", "/not-an-api-path")
        self.assertEqual(err["status"], 404)
        self.assertEqual(err["headers"].get("cache-control"), "no-store")


if __name__ == "__main__":
    unittest.main()
