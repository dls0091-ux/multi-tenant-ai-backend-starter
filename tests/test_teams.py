"""Team lifecycle: join codes (rotate / disable / expire), join lock, permissions."""
import re
import time
import unittest

import support
from support import PASSWORD, ServerProcess, login, new_user_with_team, register, request

CODE_RE = re.compile(r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")


class TeamTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(ADMIN_API_KEY=support.ADMIN_KEY).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _fresh_token(self, email):
        register(self.port, email)
        return login(self.port, email)["token"]

    def test_create_team_and_second_create_conflict(self):
        owner = new_user_with_team(self.port, "owner1@example.com", "Alpha Team")
        self.assertRegex(owner["join_code"], CODE_RE)

        me = request(self.port, "GET", "/api/teams/me", token=owner["token"])
        self.assertEqual(me["status"], 200)
        team = me["json"]["team"]
        self.assertEqual(team["name"], "Alpha Team")
        self.assertEqual(team["role"], "owner")
        self.assertEqual(team["member_count"], 1)
        self.assertEqual(team["join_code_status"], "active")
        self.assertFalse(team["join_locked"])
        self.assertNotIn("join_code", team)  # plaintext code is only returned on create/rotate

        again = request(self.port, "POST", "/api/teams", {"name": "Second Team"}, token=owner["token"])
        self.assertEqual(again["status"], 409)
        self.assertEqual(again["json"]["error"]["code"], "ALREADY_IN_TEAM")

    def test_member_joins_with_code_and_cannot_manage_team(self):
        owner = new_user_with_team(self.port, "owner2@example.com", "Beta Team")
        member_token = self._fresh_token("member2@example.com")

        joined = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=member_token)
        self.assertEqual(joined["status"], 200)
        self.assertEqual(joined["json"]["team"]["role"], "member")
        self.assertEqual(joined["json"]["team"]["member_count"], 2)

        # Members cannot rotate the code, disable it, or toggle the join lock.
        self.assertEqual(request(self.port, "POST", "/api/teams/join-code/rotate", {}, token=member_token)["status"], 403)
        self.assertEqual(request(self.port, "PATCH", "/api/teams/join-code", {"status": "disabled"},
                                 token=member_token)["status"], 403)
        self.assertEqual(request(self.port, "PATCH", "/api/teams/join-lock", {"locked": True},
                                 token=member_token)["status"], 403)
        # The member has a team now, so joining another is a conflict.
        conflict = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=member_token)
        self.assertEqual(conflict["status"], 409)

    def test_rotate_invalidates_old_code(self):
        owner = new_user_with_team(self.port, "owner3@example.com", "Gamma Team")
        old_code = owner["join_code"]
        rotated = request(self.port, "POST", "/api/teams/join-code/rotate", {}, token=owner["token"])
        self.assertEqual(rotated["status"], 200)
        new_code = rotated["json"]["join_code"]
        self.assertNotEqual(old_code, new_code)
        self.assertRegex(new_code, CODE_RE)

        user1 = self._fresh_token("joiner-old@example.com")
        bad = request(self.port, "POST", "/api/teams/join", {"code": old_code}, token=user1)
        self.assertEqual(bad["status"], 400)
        self.assertEqual(bad["json"]["error"]["code"], "INVALID_JOIN_CODE")
        self.assertEqual(bad["json"]["error"]["attempts_remaining"], 4)

        extra = request(self.port, "POST", "/api/teams/join-code/rotate",
                        {"expires_in_seconds": 10_000_000}, token=owner["token"])
        self.assertEqual(extra["status"], 400)

    def test_wrong_code_lockout(self):
        owner = new_user_with_team(self.port, "owner4@example.com", "Delta Team")
        token = self._fresh_token("guess@example.com")
        for remaining in (4, 3, 2, 1):
            r = request(self.port, "POST", "/api/teams/join", {"code": "ZZZZ-ZZZZ"}, token=token)
            self.assertEqual(r["status"], 400)
            self.assertEqual(r["json"]["error"]["attempts_remaining"], remaining)
        locked = request(self.port, "POST", "/api/teams/join", {"code": "ZZZZ-ZZZZ"}, token=token)
        self.assertEqual(locked["status"], 423)
        self.assertEqual(locked["json"]["error"]["code"], "JOIN_LOCKED")
        # Even a valid code is refused while the join lockout is active.
        still_locked = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=token)
        self.assertEqual(still_locked["status"], 423)

    def test_disabled_code_and_invalid_status(self):
        owner = new_user_with_team(self.port, "owner5@example.com", "Epsilon Team")
        disabled = request(self.port, "PATCH", "/api/teams/join-code", {"status": "disabled"}, token=owner["token"])
        self.assertEqual(disabled["status"], 200)
        self.assertEqual(disabled["json"]["team"]["join_code_status"], "disabled")

        token = self._fresh_token("joiner-disabled@example.com")
        r = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=token)
        self.assertEqual(r["status"], 400)
        self.assertEqual(r["json"]["error"]["code"], "INVALID_JOIN_CODE")

        invalid = request(self.port, "PATCH", "/api/teams/join-code", {"status": "paused"}, token=owner["token"])
        self.assertEqual(invalid["status"], 400)

        enabled = request(self.port, "PATCH", "/api/teams/join-code", {"status": "active"}, token=owner["token"])
        self.assertEqual(enabled["status"], 200)
        ok = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=token)
        self.assertEqual(ok["status"], 200)

    def test_team_join_lock_blocks_new_members(self):
        owner = new_user_with_team(self.port, "owner6@example.com", "Zeta Team")
        locked = request(self.port, "PATCH", "/api/teams/join-lock", {"locked": True}, token=owner["token"])
        self.assertEqual(locked["status"], 200)
        self.assertTrue(locked["json"]["team"]["join_locked"])

        token = self._fresh_token("joiner-closed@example.com")
        r = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=token)
        self.assertEqual(r["status"], 403)
        self.assertEqual(r["json"]["error"]["code"], "JOIN_CLOSED")

        reopened = request(self.port, "PATCH", "/api/teams/join-lock", {"locked": False}, token=owner["token"])
        self.assertEqual(reopened["status"], 200)
        ok = request(self.port, "POST", "/api/teams/join", {"code": owner["join_code"]}, token=token)
        self.assertEqual(ok["status"], 200)

    def test_expiring_join_code(self):
        owner = new_user_with_team(self.port, "owner7@example.com", "Eta Team")
        rotated = request(self.port, "POST", "/api/teams/join-code/rotate",
                          {"expires_in_seconds": 1}, token=owner["token"])
        self.assertEqual(rotated["status"], 200)
        code = rotated["json"]["join_code"]
        self.assertIsNotNone(rotated["json"]["join_code_expires_at"])
        time.sleep(1.3)
        token = self._fresh_token("joiner-late@example.com")
        r = request(self.port, "POST", "/api/teams/join", {"code": code}, token=token)
        self.assertEqual(r["status"], 400)
        self.assertEqual(r["json"]["error"]["code"], "INVALID_JOIN_CODE")

    def test_user_without_team(self):
        token = self._fresh_token("lonely@example.com")
        self.assertEqual(request(self.port, "GET", "/api/teams/me", token=token)["status"], 403)
        r = request(self.port, "POST", "/api/teams/join-code/rotate", {}, token=token)
        self.assertEqual(r["status"], 403)
        self.assertEqual(r["json"]["error"]["code"], "FORBIDDEN")

    def test_team_name_validation(self):
        token = self._fresh_token("namer@example.com")
        self.assertEqual(request(self.port, "POST", "/api/teams", {"name": ""}, token=token)["status"], 400)
        self.assertEqual(request(self.port, "POST", "/api/teams", {"name": "x" * 81}, token=token)["status"], 400)
        self.assertEqual(request(self.port, "POST", "/api/teams", {"name": "ok", "extra": PASSWORD},
                                 token=token)["status"], 201)


if __name__ == "__main__":
    unittest.main()
