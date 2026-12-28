"""Tenant isolation (RLS model): list/search scoping, cross-team 403 blocking,
ignored client-supplied team_id, audit log entries."""
import unittest

import support
from support import ServerProcess, admin_request, login, new_user_with_team, register, request


class TenantIsolationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(ADMIN_API_KEY=support.ADMIN_KEY).start()
        cls.port = cls.srv.port

        cls.a = new_user_with_team(cls.port, "tenant-a@example.com", "Team Alpha")
        cls.b = new_user_with_team(cls.port, "tenant-b@example.com", "Team Beta")

        cls.note_a = request(cls.port, "POST", "/api/notes",
                             {"title": "Alpha roadmap", "body": "alpha-only secret plan"},
                             token=cls.a["token"])["json"]["note"]
        cls.note_b = request(cls.port, "POST", "/api/notes",
                             {"title": "Beta roadmap", "body": "beta-only secret plan"},
                             token=cls.b["token"])["json"]["note"]

        # C is a regular member of Team Alpha (joined with the join code).
        register(cls.port, "tenant-c@example.com")
        cls.c_token = login(cls.port, "tenant-c@example.com")["token"]
        joined = request(cls.port, "POST", "/api/teams/join", {"code": cls.a["join_code"]}, token=cls.c_token)
        assert joined["status"] == 200, joined
        cls.c = {"token": cls.c_token}

        # D belongs to no team at all.
        register(cls.port, "tenant-d@example.com")
        cls.d_token = login(cls.port, "tenant-d@example.com")["token"]

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def test_list_is_scoped_to_the_actors_team(self):
        ra = request(self.port, "GET", "/api/notes", token=self.a["token"])
        self.assertEqual(ra["status"], 200)
        titles_a = [n["title"] for n in ra["json"]["notes"]]
        self.assertIn("Alpha roadmap", titles_a)
        self.assertNotIn("Beta roadmap", titles_a)

        rb = request(self.port, "GET", "/api/notes", token=self.b["token"])
        titles_b = [n["title"] for n in rb["json"]["notes"]]
        self.assertIn("Beta roadmap", titles_b)
        self.assertNotIn("Alpha roadmap", titles_b)

    def test_search_never_crosses_tenants(self):
        own = request(self.port, "GET", "/api/notes?q=alpha-only", token=self.a["token"])
        self.assertEqual(len(own["json"]["notes"]), 1)
        cross = request(self.port, "GET", "/api/notes?q=alpha-only", token=self.b["token"])
        self.assertEqual(cross["json"]["notes"], [])

    def test_cross_team_read_is_403_and_returns_no_data(self):
        r = request(self.port, "GET", f"/api/notes/{self.note_a['id']}", token=self.b["token"])
        self.assertEqual(r["status"], 403)
        err = r["json"]["error"]
        self.assertEqual(err["code"], "RLS_DENIED")
        self.assertEqual(err["resource"], "note")
        self.assertEqual(err["resource_id"], self.note_a["id"])
        self.assertNotIn("note", r["json"])
        self.assertNotIn("Alpha roadmap", r["text"])
        self.assertNotIn("alpha-only", r["text"])

        # The owner still reads it normally.
        ok = request(self.port, "GET", f"/api/notes/{self.note_a['id']}", token=self.a["token"])
        self.assertEqual(ok["status"], 200)
        self.assertEqual(ok["json"]["note"]["title"], "Alpha roadmap")

    def test_cross_team_update_and_delete_are_403(self):
        patch = request(self.port, "PATCH", f"/api/notes/{self.note_a['id']}",
                        {"title": "hijacked"}, token=self.b["token"])
        self.assertEqual(patch["status"], 403)
        self.assertEqual(patch["json"]["error"]["code"], "RLS_DENIED")

        delete = request(self.port, "DELETE", f"/api/notes/{self.note_a['id']}", token=self.b["token"])
        self.assertEqual(delete["status"], 403)
        self.assertEqual(delete["json"]["error"]["code"], "RLS_DENIED")

        still = request(self.port, "GET", f"/api/notes/{self.note_a['id']}", token=self.a["token"])
        self.assertEqual(still["status"], 200)
        self.assertEqual(still["json"]["note"]["title"], "Alpha roadmap")

    def test_unknown_id_is_404(self):
        r = request(self.port, "GET", "/api/notes/999999", token=self.b["token"])
        self.assertEqual(r["status"], 404)
        self.assertEqual(r["json"]["error"]["code"], "NOT_FOUND")

    def test_create_ignores_client_supplied_team_id(self):
        r = request(self.port, "POST", "/api/notes",
                    {"title": "Sneaky note", "body": "tries to land in team A", "team_id": self.a["team_id"]},
                    token=self.b["token"])
        self.assertEqual(r["status"], 201)
        created = r["json"]["note"]
        self.assertEqual(created["team_id"], self.b["team_id"])
        self.assertNotEqual(created["team_id"], self.a["team_id"])

        # Team A cannot read the note even though team A's id was in the request body.
        cross = request(self.port, "GET", f"/api/notes/{created['id']}", token=self.a["token"])
        self.assertEqual(cross["status"], 403)
        self.assertEqual(cross["json"]["error"]["code"], "RLS_DENIED")

    def test_team_members_share_their_own_teams_data(self):
        r = request(self.port, "GET", f"/api/notes/{self.note_a['id']}", token=self.c["token"])
        self.assertEqual(r["status"], 200)
        self.assertEqual(r["json"]["note"]["title"], "Alpha roadmap")

        created = request(self.port, "POST", "/api/notes", {"title": "Member note"},
                          token=self.c["token"])
        self.assertEqual(created["status"], 201)
        self.assertEqual(created["json"]["note"]["team_id"], self.a["team_id"])

        lst = request(self.port, "GET", "/api/notes", token=self.a["token"])
        self.assertIn("Member note", [n["title"] for n in lst["json"]["notes"]])

    def test_user_without_team_is_blocked(self):
        self.assertEqual(request(self.port, "GET", "/api/notes", token=self.d_token)["status"], 403)
        self.assertEqual(request(self.port, "POST", "/api/notes", {"title": "x"}, token=self.d_token)["status"], 403)
        self.assertEqual(request(self.port, "GET", f"/api/notes/{self.note_a['id']}",
                                 token=self.d_token)["status"], 403)
        self.assertEqual(request(self.port, "GET", "/api/usage", token=self.d_token)["status"], 403)
        self.assertEqual(request(self.port, "POST", "/api/ai/chat", {"prompt": "hi"},
                                 token=self.d_token)["status"], 403)

    def test_rls_denials_are_audited_and_audit_needs_admin_key(self):
        admin = admin_request(self.port, "GET", "/api/admin/audit?limit=200")
        self.assertEqual(admin["status"], 200)
        denied = [e for e in admin["json"]["audit"] if e["action"] == "rls_denied"]
        self.assertGreaterEqual(len(denied), 2)
        self.assertTrue(any(f"note:{self.note_a['id']}" in e["detail"] for e in denied))
        self.assertEqual(denied[0]["team_id"], self.b["team_id"])

        no_key = request(self.port, "GET", "/api/admin/audit")
        self.assertEqual(no_key["status"], 401)
        wrong_key = request(self.port, "GET", "/api/admin/audit", headers={"X-Admin-Key": "wrong"})
        self.assertEqual(wrong_key["status"], 401)

    def test_note_validation(self):
        tok = self.a["token"]
        self.assertEqual(request(self.port, "POST", "/api/notes", {}, token=tok)["status"], 400)
        self.assertEqual(request(self.port, "POST", "/api/notes", {"title": "   "}, token=tok)["status"], 400)
        self.assertEqual(request(self.port, "POST", "/api/notes", {"title": "x" * 201}, token=tok)["status"], 400)
        self.assertEqual(request(self.port, "PATCH", f"/api/notes/{self.note_a['id']}", {},
                                 token=tok)["status"], 400)
        self.assertEqual(request(self.port, "GET", "/api/notes/not-a-number", token=tok)["status"], 400)


if __name__ == "__main__":
    unittest.main()
