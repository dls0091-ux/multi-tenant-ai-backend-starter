"""Test helpers (standard library only).

Spawns server/app.py as a subprocess on an ephemeral port (PORT=0), reads the
READY line to learn the port, and talks HTTP / SSE to it.
"""
import http.client
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_PATH = os.path.join(REPO_ROOT, "server", "app.py")
ADMIN_KEY = "test-admin-key"
PASSWORD = "test-password-123"


def _clean_env(extra: dict) -> dict:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for key, value in extra.items():
        env[key] = str(value)
    return env


class ServerProcess:
    def __init__(self, db_path: str | None = None, **env):
        self.tmpdir = tempfile.mkdtemp(prefix="mt-proxy-")
        self.db_path = db_path or os.path.join(self.tmpdir, "app.db")
        self.env = _clean_env({"DB_PATH": self.db_path, **env})
        self.proc = None
        self.port = None
        self.lines: list[str] = []
        self._q: queue.Queue = queue.Queue()

    def start(self):
        self.proc = subprocess.Popen(
            [sys.executable, SERVER_PATH],
            env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1,
        )
        for stream in (self.proc.stdout, self.proc.stderr):
            threading.Thread(target=self._pump, args=(stream,), daemon=True).start()
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                line = self._q.get(timeout=0.2)
            except queue.Empty:
                if self.proc.poll() is not None:
                    break
                continue
            self.lines.append(line)
            if line.startswith("READY "):
                self.port = int(line.split("port=")[1].split()[0])
                return self
        raise RuntimeError("server did not start:\n" + "".join(self.lines))

    def _pump(self, stream):
        try:
            for line in stream:
                self._q.put(line)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def request(port, method, path, body=None, token=None, headers=None, raw_body=None, timeout=30):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    h = {"Accept": "application/json"}
    payload = None
    if raw_body is not None:
        payload = raw_body
        h["Content-Type"] = "application/json"
    elif body is not None:
        payload = json.dumps(body).encode("utf-8")
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = "Bearer " + token
    if headers:
        h.update(headers)
    try:
        conn.request(method, path, body=payload, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        parsed = None
        try:
            parsed = json.loads(data.decode("utf-8"))
        except Exception:
            parsed = None
        return {
            "status": resp.status,
            "json": parsed,
            "text": data.decode("utf-8", "replace"),
            "headers": {k.lower(): v for k, v in resp.getheaders()},
        }
    finally:
        conn.close()


def sse_request(port, path, body, token=None, timeout=30):
    """POST and parse Server-Sent Events. Returns (status, [(event, data)], raw_text)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {"Content-Type": "application/json", "Accept": "text/event-stream"}
    if token:
        headers["Authorization"] = "Bearer " + token
    conn.request("POST", path, body=json.dumps(body).encode("utf-8"), headers=headers)
    resp = conn.getresponse()
    if resp.status != 200:
        data = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, [], data
    events = []
    raw = []
    event_name = None
    data_lines = []
    while True:
        line = resp.readline()
        if not line:
            break
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        raw.append(text)
        if text == "":
            if data_lines:
                events.append((event_name, json.loads("\n".join(data_lines))))
                event_name, data_lines = None, []
            else:
                event_name = None
            continue
        if text.startswith("event: "):
            event_name = text[len("event: "):]
        elif text.startswith("data: "):
            data_lines.append(text[len("data: "):])
    conn.close()
    return resp.status, events, "\n".join(raw)


def register(port, email, display_name="Test User"):
    r = request(port, "POST", "/api/auth/register",
                {"email": email, "display_name": display_name, "password": PASSWORD})
    assert r["status"] == 201, r
    return r["json"]["user"]


def login(port, email):
    r = request(port, "POST", "/api/auth/login", {"email": email, "password": PASSWORD})
    assert r["status"] == 200, r
    return r["json"]


def new_user_with_team(port, email, team_name, display_name="Test User"):
    register(port, email, display_name)
    session = login(port, email)
    r = request(port, "POST", "/api/teams", {"name": team_name}, token=session["token"])
    assert r["status"] == 201, r
    return {
        "email": email,
        "token": session["token"],
        "user": session["user"],
        "team_id": r["json"]["team"]["id"],
        "join_code": r["json"]["join_code"],
    }


def admin_request(port, method, path, body=None, key=ADMIN_KEY):
    return request(port, method, path, body, headers={"X-Admin-Key": key})
