"""Input validation and SQL injection resistance.

All SQL uses parameter binding; URL ids must be plain positive integers; LIKE
wildcards in the search term are escaped; malformed JSON and oversized bodies
are rejected cleanly.
"""
import unittest
from urllib.parse import quote

import support
from support import PASSWORD, ServerProcess, admin_request, new_user_with_team, request


class SqlInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(ADMIN_API_KEY=support.ADMIN_KEY).start()
        cls.port = cls.srv.port
        cls.a = new_user_with_team(cls.port, "sqli-a@example.com", "Team Alpha")
        cls.b = new_user_with_team(cls.port, "sqli-b@example.com", "Team Beta")
        cls.note_a = request(cls.port, "POST", "/api/notes",
                             {"title": "Alpha roadmap", "body": "alpha secret"},
                             token=cls.a["token"])["json"]["note"]

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_note_id_path_rejects_injection_strings(self):
        token = self.b["token"]
        payloads = [
            f"{self.note_a['id']} OR 1=1",
            f"{self.note_a['id']};DROP TABLE notes",
            f"{self.note_a['id']}'--",
            "-1",
            "0",
            "1e5",
            "99999999999999999999",  # 20 digits > 18 digit limit
            "%20",
        ]
        for payload in payloads:
            r = request(self.port, "GET", "/api/notes/" + quote(payload, safe=""), token=token)
            self.assertEqual(r["status"], 400, f"payload={payload!r} -> {r}")
            self.assertEqual(r["json"]["error"]["code"], "INVALID_ID")

    def test_search_term_is_parameter_bound(self):
        token = self.b["token"]
        for term in ("' OR '1'='1", "'; DROP TABLE notes; --", "alpha' UNION SELECT * FROM notes --"):
            r = request(self.port, "GET", "/api/notes?q=" + quote(term), token=token)
            self.assertEqual(r["status"], 200, r)
            self.assertEqual(r["json"]["notes"], [], f"term={term!r} leaked rows")
        # The table and team A's note are intact.
        ok = request(self.port, "GET", f"/api/notes/{self.note_a['id']}", token=self.a["token"])
        self.assertEqual(ok["status"], 200)

    def test_like_wildcards_are_escaped(self):
        token = self.b["token"]
        for wildcard in ("%", "_", "\\", "%%"):
            r = request(self.port, "GET", "/api/notes?q=" + quote(wildcard), token=token)
            self.assertEqual(r["status"], 200, r)
            self.assertEqual(r["json"]["notes"], [], f"wildcard={wildcard!r} matched rows of another team")

    def test_stored_injection_text_is_data_not_sql(self):
        title = "x'); DROP TABLE notes; --"
        created = request(self.port, "POST", "/api/notes", {"title": title, "body": "looks like sql"},
                          token=self.a["token"])
        self.assertEqual(created["status"], 201)
        note_id = created["json"]["note"]["id"]
        fetched = request(self.port, "GET", f"/api/notes/{note_id}", token=self.a["token"])
        self.assertEqual(fetched["json"]["note"]["title"], title)

        found = request(self.port, "GET", "/api/notes?q=" + quote("DROP TABLE"), token=self.a["token"])
        self.assertEqual([n["id"] for n in found["json"]["notes"]], [note_id])
        # Previous note still exists -> the table was not dropped.
        self.assertEqual(request(self.port, "GET", f"/api/notes/{self.note_a['id']}",
                                 token=self.a["token"])["status"], 200)
        request(self.port, "DELETE", f"/api/notes/{note_id}", token=self.a["token"])

    def test_login_email_injection_is_not_executed(self):
        r = request(self.port, "POST", "/api/auth/login",
                    {"email": "a' OR '1'='1@example.com", "password": PASSWORD})
        self.assertEqual(r["status"], 401)
        bad_register = request(self.port, "POST", "/api/auth/register",
                               {"email": "a' OR '1'='1@example.com", "display_name": "X", "password": PASSWORD})
        self.assertEqual(bad_register["status"], 400)

    def test_admin_path_id_rejects_injection(self):
        r = admin_request(self.port, "GET", "/api/admin/teams/" + quote("1 OR 1=1", safe="") + "/usage")
        self.assertEqual(r["status"], 400)
        self.assertEqual(r["json"]["error"]["code"], "INVALID_ID")

    def test_malformed_json_and_oversized_body(self):
        token = self.a["token"]
        bad = request(self.port, "POST", "/api/notes", token=token, raw_body=b"{not json")
        self.assertEqual(bad["status"], 400)
        self.assertEqual(bad["json"]["error"]["code"], "INVALID_JSON")

        array_body = request(self.port, "POST", "/api/notes", token=token, raw_body=b"[1,2,3]")
        self.assertEqual(array_body["status"], 400)
        self.assertEqual(array_body["json"]["error"]["code"], "INVALID_JSON")

        empty = request(self.port, "POST", "/api/notes", token=token)
        self.assertEqual(empty["status"], 400)
        self.assertEqual(empty["json"]["error"]["code"], "EMPTY_BODY")

        huge = request(self.port, "POST", "/api/notes",
                       {"title": "big", "body": "x" * 70_000}, token=token)
        self.assertEqual(huge["status"], 413)
        self.assertEqual(huge["json"]["error"]["code"], "PAYLOAD_TOO_LARGE")

        # The server is still healthy after rejecting the oversized body.
        self.assertEqual(request(self.port, "GET", "/healthz")["status"], 200)

    def test_query_parameter_validation(self):
        token = self.a["token"]
        self.assertEqual(request(self.port, "GET", "/api/notes?limit=abc", token=token)["status"], 400)
        self.assertEqual(request(self.port, "GET", "/api/notes?limit=0", token=token)["status"], 400)
        self.assertEqual(request(self.port, "GET", "/api/notes?limit=500", token=token)["status"], 400)
        self.assertEqual(request(self.port, "GET", "/api/notes?q=" + "a" * 101, token=token)["status"], 400)

    def test_unicode_is_stored_and_returned_intact(self):
        title = "회의 메모 — αβγ 🚀"
        created = request(self.port, "POST", "/api/notes", {"title": title, "body": "본문 ✓"},
                          token=self.a["token"])
        self.assertEqual(created["status"], 201)
        self.assertEqual(created["json"]["note"]["title"], title)
        self.assertEqual(created["json"]["note"]["body"], "본문 ✓")


if __name__ == "__main__":
    unittest.main()
