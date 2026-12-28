"""SSE streaming: event sequence, parity with non-streaming, provider failure
events, quota release, and client disconnect handling."""
import json
import socket
import time
import unittest

import support
from support import ServerProcess, admin_request, new_user_with_team, request, sse_request


class SseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ServerProcess(
            ADMIN_API_KEY=support.ADMIN_KEY,
            AI_PROVIDER_TIMEOUT_SECONDS="0.3",
            MOCK_AI_CHUNK_DELAY_MS="1",
            MOCK_AI_SLOW_CHUNK_DELAY_MS="70",
        ).start()
        cls.port = cls.srv.port

    @classmethod
    def tearDownClass(cls):
        cls.srv.stop()

    def _team(self):
        return new_user_with_team(self.port, f"sse-{self._testMethodName}@example.com", "SSE Team")

    def test_stream_events_match_non_stream_reply(self):
        team = self._team()
        prompt = "Explain per-team quotas briefly."
        plain = request(self.port, "POST", "/api/ai/chat", {"prompt": prompt, "max_tokens": 100},
                        token=team["token"])
        self.assertEqual(plain["status"], 200)

        status, events, raw = sse_request(self.port, "/api/ai/chat/stream",
                                          {"prompt": prompt, "max_tokens": 100}, token=team["token"])
        self.assertEqual(status, 200)
        names = [name for name, _ in events]
        self.assertEqual(names[0], "meta")
        self.assertEqual(names[-2:], ["usage", "done"])
        self.assertGreaterEqual(names.count("delta"), 2, "expected multiple delta chunks")

        meta = events[0][1]
        self.assertTrue(meta["mock"])
        self.assertEqual(meta["mode"], "mock")
        self.assertEqual(meta["model"], plain["json"]["model"])
        self.assertEqual(meta["requested_max_tokens"], 100)

        streamed_text = "".join(data["text"] for name, data in events if name == "delta")
        self.assertEqual(streamed_text, plain["json"]["reply"])

        usage = events[-2][1]
        self.assertEqual(usage["prompt_tokens"], plain["json"]["usage"]["prompt_tokens"])
        self.assertEqual(usage["completion_tokens"], plain["json"]["usage"]["completion_tokens"])
        self.assertEqual(usage["total_tokens"], plain["json"]["usage"]["total_tokens"])
        self.assertEqual(usage["quota"]["daily_requests"]["used"], 2)  # non-stream + stream
        self.assertEqual(usage["quota"]["concurrent_requests"]["in_flight"], 0)

        done = events[-1][1]
        self.assertEqual(done["finish_reason"], "stop")
        self.assertEqual(done["request_id"], meta["request_id"])

        sse_frames = [line for line in raw.split("\n") if line.startswith("event: ")]
        self.assertEqual(len(sse_frames), len(events))

    def test_stream_provider_error_sends_error_event_and_releases_quota(self):
        team = self._team()
        status, events, _ = sse_request(self.port, "/api/ai/chat/stream",
                                        {"prompt": "fail please", "simulate": "error"}, token=team["token"])
        self.assertEqual(status, 200)
        names = [name for name, _ in events]
        self.assertEqual(names, ["meta", "error"])
        err = events[1][1]
        self.assertEqual(err["code"], "AI_PROVIDER_ERROR")
        self.assertIn("request_id", err)

        quota = request(self.port, "GET", "/api/usage", token=team["token"])["json"]["quota"]
        self.assertEqual(quota["daily_requests"]["used"], 0)
        self.assertEqual(quota["concurrent_requests"]["in_flight"], 0)

        calls = admin_request(self.port, "GET", "/api/admin/ai-calls?limit=20")["json"]["ai_calls"]
        mine = [c for c in calls if c["team_id"] == team["team_id"]]
        self.assertEqual(mine[0]["status"], "provider_error")
        self.assertEqual(mine[0]["stream"], 1)

    def test_stream_timeout_sends_error_event_and_releases_quota(self):
        team = self._team()
        status, events, _ = sse_request(self.port, "/api/ai/chat/stream",
                                        {"prompt": "time out please", "simulate": "timeout"}, token=team["token"])
        self.assertEqual(status, 200)
        names = [name for name, _ in events]
        self.assertEqual(names, ["meta", "error"])
        self.assertEqual(events[1][1]["code"], "AI_TIMEOUT")
        quota = request(self.port, "GET", "/api/usage", token=team["token"])["json"]["quota"]
        self.assertEqual(quota["daily_requests"]["used"], 0)
        self.assertEqual(quota["concurrent_requests"]["in_flight"], 0)

    def test_stream_requires_auth_and_team(self):
        status, _, raw = sse_request(self.port, "/api/ai/chat/stream", {"prompt": "no token"})
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(raw)["error"]["code"], "UNAUTHENTICATED")

        support.register(self.port, "sse-noteam@example.com")
        token = support.login(self.port, "sse-noteam@example.com")["token"]
        status, _, raw = sse_request(self.port, "/api/ai/chat/stream", {"prompt": "no team"}, token=token)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw)["error"]["code"], "NO_TEAM")

    def test_stream_validation_errors(self):
        team = self._team()
        for body in ({"prompt": ""}, {"prompt": "x" * 4001}, {"prompt": "hi", "simulate": "bogus"},
                     {"prompt": "hi", "max_tokens": 5000}):
            status, _, raw = sse_request(self.port, "/api/ai/chat/stream", body, token=team["token"])
            self.assertEqual(status, 400, f"body={body}")
            self.assertEqual(json.loads(raw)["error"]["code"], "VALIDATION")

    def test_stream_client_disconnect_is_handled(self):
        team = self._team()
        body = json.dumps({"prompt": "disconnect me early", "max_tokens": 200, "simulate": "slow"}).encode()
        raw_request = (
            "POST /api/ai/chat/stream HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            f"Authorization: Bearer {team['token']}\r\n"
            "Content-Type: application/json\r\n"
            "Accept: text/event-stream\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode() + body
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.settimeout(5)
        sock.sendall(raw_request)
        buffer = b""
        while b"event: meta" not in buffer:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buffer += chunk
        self.assertIn(b"event: meta", buffer)
        sock.close()  # client goes away mid-stream

        deadline = time.time() + 10
        record = None
        while time.time() < deadline:
            calls = admin_request(self.port, "GET", "/api/admin/ai-calls?limit=20")["json"]["ai_calls"]
            matches = [c for c in calls if c["team_id"] == team["team_id"] and c["stream"] == 1]
            if matches and matches[0]["status"] == "client_disconnected":
                record = matches[0]
                break
            time.sleep(0.1)
        self.assertIsNotNone(record, "disconnect was not recorded as client_disconnected")

        quota = request(self.port, "GET", "/api/usage", token=team["token"])["json"]["quota"]
        self.assertEqual(quota["concurrent_requests"]["in_flight"], 0)
        self.assertEqual(quota["daily_requests"]["used"], 1)


if __name__ == "__main__":
    unittest.main()
