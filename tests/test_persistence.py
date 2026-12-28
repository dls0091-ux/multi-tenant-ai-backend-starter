"""Restart persistence: data, sessions, quota usage and join codes survive a
server stop and start against the same SQLite database file."""
import os
import shutil
import tempfile
import unittest

import support
from support import ServerProcess, admin_request, login, register, request


class PersistenceTests(unittest.TestCase):
    def test_state_survives_restart(self):
        workdir = tempfile.mkdtemp(prefix="mt-persist-")
        db_path = os.path.join(workdir, "app.db")
        srv1 = srv2 = None
        try:
            srv1 = ServerProcess(db_path=db_path, ADMIN_API_KEY=support.ADMIN_KEY).start()
            port = srv1.port

            register(port, "persist@example.com", "Persistent User")
            session = login(port, "persist@example.com")
            token = session["token"]

            created = request(port, "POST", "/api/teams", {"name": "Persist Team"}, token=token)
            self.assertEqual(created["status"], 201)
            team_id = created["json"]["team"]["id"]
            join_code = created["json"]["join_code"]

            note = request(port, "POST", "/api/notes",
                           {"title": "Persisted note", "body": "survives restart"}, token=token)
            self.assertEqual(note["status"], 201)
            note_id = note["json"]["note"]["id"]

            chat = request(port, "POST", "/api/ai/chat", {"prompt": "remember me"}, token=token)
            self.assertEqual(chat["status"], 200)

            before = request(port, "GET", "/api/usage", token=token)["json"]["quota"]
            self.assertEqual(before["daily_requests"]["used"], 1)

            srv1.stop()
            srv1 = None

            # --- second process, same database file
            srv2 = ServerProcess(db_path=db_path, ADMIN_API_KEY=support.ADMIN_KEY).start()
            port2 = srv2.port

            # The bearer token is still valid because sessions live in SQLite.
            me = request(port2, "GET", "/api/me", token=token)
            self.assertEqual(me["status"], 200)
            self.assertEqual(me["json"]["team"]["name"], "Persist Team")
            self.assertEqual(me["json"]["team_id"], team_id)

            fetched = request(port2, "GET", f"/api/notes/{note_id}", token=token)
            self.assertEqual(fetched["status"], 200)
            self.assertEqual(fetched["json"]["note"]["title"], "Persisted note")

            listed = request(port2, "GET", "/api/notes", token=token)["json"]["notes"]
            self.assertEqual([n["id"] for n in listed], [note_id])

            after = request(port2, "GET", "/api/usage", token=token)["json"]["quota"]
            self.assertEqual(after["daily_requests"]["used"], 1)
            self.assertEqual(after["monthly_tokens"]["used"], before["monthly_tokens"]["used"])
            self.assertEqual(after["monthly_spend_usd"]["used"], before["monthly_spend_usd"]["used"])
            self.assertEqual(after["concurrent_requests"]["in_flight"], 0)

            # A fresh login still reports the team, and the old join code still works.
            session2 = login(port2, "persist@example.com")
            self.assertEqual(session2["team"]["id"], team_id)

            register(port2, "late-joiner@example.com")
            joiner_token = login(port2, "late-joiner@example.com")["token"]
            joined = request(port2, "POST", "/api/teams/join", {"code": join_code}, token=joiner_token)
            self.assertEqual(joined["status"], 200)
            self.assertEqual(joined["json"]["team"]["id"], team_id)

            # The AI call log also persisted.
            calls = admin_request(port2, "GET", "/api/admin/ai-calls?limit=10")["json"]["ai_calls"]
            self.assertTrue(any(c["team_id"] == team_id and c["status"] == "ok" for c in calls))
        finally:
            if srv1 is not None:
                srv1.stop()
            if srv2 is not None:
                srv2.stop()
            shutil.rmtree(workdir, ignore_errors=True)
            if srv1 is not None:
                shutil.rmtree(srv1.tmpdir, ignore_errors=True)
            if srv2 is not None:
                shutil.rmtree(srv2.tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
