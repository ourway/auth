import hashlib
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scripts import replay_namespace as replay

KEY = "0b7f6a1e-3c2d-4e5f-8a9b-1c2d3e4f5a6b"


def fingerprint(key: str) -> str:
    return hashlib.sha256(key.lower().encode()).hexdigest()[:12]


class FakeAuth:
    def __init__(self, roles=None, strict=True, user_keys=None, forced_fingerprint=None, refuse_memberships=False):
        self.roles = {}
        for role, (permissions, members) in (roles or {}).items():
            self.roles[role] = {"permissions": set(permissions), "members": set(members)}
        self.strict = strict
        self.user_keys = dict(user_keys or {})
        self.forced_fingerprint = forced_fingerprint
        self.refuse_memberships = refuse_memberships
        self.calls = []
        self.failures = {}
        self.retry_after = None

    def summary(self, fp: str) -> dict:
        return {
            "data": {
                "fingerprint": fp,
                "roles": len(self.roles),
                "permissions": sum(len(v["permissions"]) for v in self.roles.values()),
                "memberships": sum(len(v["members"]) for v in self.roles.values()),
                "api_keys": sum(self.user_keys.values()),
                "settings": True,
                "recovery_key": False,
            }
        }

    def dispatch(self, method: str, path: str, key: str, body: dict | None):
        self.calls.append((method, path))
        queue = self.failures.get((method, path))
        if queue:
            return queue.pop(0), {"error": "injected"}
        parts = urllib.parse.unquote(path).strip("/").split("/")
        fp = self.forced_fingerprint or fingerprint(key)
        if parts == ["api", "namespace"] and method == "GET":
            return 200, self.summary(fp)
        if parts == ["api", "settings"]:
            if method == "GET":
                return 200, {"data": {"strict_users": self.strict}}
            self.strict = bool((body or {}).get("strict_users"))
            return 200, {"data": {"strict_users": self.strict}}
        if parts == ["api", "roles"] and method == "GET":
            return 200, {"result": [{"description": None, "role": r} for r in sorted(self.roles)]}
        if len(parts) == 3 and parts[:2] == ["api", "role_permissions"] and method == "GET":
            role = parts[2]
            if role not in self.roles:
                return 404, {"error": "no such role"}
            return 200, {"code": 200, "data": [{"name": p} for p in sorted(self.roles[role]["permissions"])]}
        if len(parts) == 3 and parts[:2] == ["api", "members"] and method == "GET":
            role = parts[2]
            if role not in self.roles:
                return 404, {"error": "no such role"}
            return 200, {"result": [{"role": role, "user": u} for u in sorted(self.roles[role]["members"])]}
        if len(parts) == 3 and parts[:2] == ["api", "role"] and method == "POST":
            self.roles.setdefault(parts[2], {"permissions": set(), "members": set()})
            return 200, {"result": True}
        if len(parts) == 4 and parts[:2] == ["api", "permission"] and method == "POST":
            self.roles[parts[2]]["permissions"].add(parts[3])
            return 200, {"result": True}
        if len(parts) == 4 and parts[:2] == ["api", "membership"] and method == "POST":
            user, role = parts[2], parts[3]
            if self.refuse_memberships or (self.strict and user not in self.key_backed()):
                return 409, {"result": False, "reason": "user_not_key_backed"}
            self.roles[role]["members"].add(user)
            return 200, {"result": True}
        if len(parts) == 4 and parts[:3] == ["api", "apikeys", "user"] and method == "GET":
            return 200, {"data": {"count": self.user_keys.get(parts[3], 0), "keys": []}}
        if method == "DELETE":
            return 405, {"error": "replay must never delete"}
        return 404, {"error": f"no route for {method} {path}"}

    def key_backed(self) -> set:
        return {u for u, n in self.user_keys.items() if n}


def serve(state: FakeAuth, request) -> str:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def handle_call(self, method):
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else None
            auth = self.headers.get("Authorization", "")
            key = auth.split(" ", 1)[1] if " " in auth else ""
            status, payload = state.dispatch(method, urllib.parse.urlsplit(self.path).path, key, body)
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            if status == 429 and state.retry_after:
                self.send_header("Retry-After", state.retry_after)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.handle_call("GET")

        def do_POST(self):
            self.handle_call("POST")

        def do_PUT(self):
            self.handle_call("PUT")

        def do_DELETE(self):
            self.handle_call("DELETE")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    request.addfinalizer(server.shutdown)
    return f"http://127.0.0.1:{server.server_address[1]}"


SOURCE_ROLES = {
    "owner": ({"billing_manage", "monitors_write"}, {"user-a", "svc_owner"}),
    "admin": ({"monitors_write"}, {"user-b"}),
    "viewer": ({"monitors_read"}, {"user-b"}),
}


@pytest.fixture
def two(request, monkeypatch):
    monkeypatch.setenv(replay.KEY_VARIABLE, KEY)
    monkeypatch.setattr(replay.time, "sleep", lambda seconds: None)

    def start(source: FakeAuth, target: FakeAuth):
        return serve(source, request), serve(target, request)

    return start


def run(source: str, target: str, apply: bool = False) -> int:
    argv = ["--source", source, "--target", target, "--exclude-user", "svc_owner"]
    return replay.main(argv + (["--apply"] if apply else []))


def writes(state: FakeAuth) -> list:
    return [call for call in state.calls if call[0] != "GET"]


def test_dry_run_prints_the_diff_and_writes_nothing(two, capsys):
    target_state = FakeAuth()
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), target_state)
    assert run(source, target) == 0
    out = capsys.readouterr().out
    assert "+ admin" in out and "+ owner billing_manage" in out and "+ owner user-a" in out
    assert "dry run: nothing written" in out
    assert writes(target_state) == []


def test_apply_copies_roles_permissions_and_memberships(two, capsys):
    target_state = FakeAuth()
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), target_state)
    assert run(source, target, apply=True) == 0
    assert target_state.roles["owner"]["permissions"] == {"billing_manage", "monitors_write"}
    assert target_state.roles["owner"]["members"] == {"user-a"}
    assert target_state.roles["admin"]["members"] == {"user-b"}
    assert target_state.roles["viewer"]["members"] == {"user-b"}
    assert "svc_owner" not in {u for v in target_state.roles.values() for u in v["members"]}
    assert target_state.strict is False
    out = capsys.readouterr().out
    assert "replay: target matches the source" in out
    assert all(call[0] in ("POST", "PUT") for call in writes(target_state))


def test_a_second_run_changes_nothing(two):
    target_state = FakeAuth()
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), target_state)
    assert run(source, target, apply=True) == 0
    before = len(writes(target_state))
    assert run(source, target, apply=True) == 0
    assert len(writes(target_state)) == before
    assert target_state.roles["owner"]["members"] == {"user-a"}


def test_strict_users_is_turned_off_for_memberships_and_restored(two):
    target_state = FakeAuth(strict=True)
    source, target = two(FakeAuth(SOURCE_ROLES, strict=True), target_state)
    assert run(source, target, apply=True) == 0
    assert target_state.strict is True
    sequence = [call for call in target_state.calls if call[0] != "GET"]
    settings = [i for i, call in enumerate(sequence) if call == ("PUT", "/api/settings")]
    memberships = [i for i, call in enumerate(sequence) if call[0] == "POST" and call[1].startswith("/api/membership/")]
    assert len(settings) == 2 and memberships
    assert max(settings[:1]) < min(memberships) and min(settings[1:]) > max(memberships)


def test_a_refused_membership_fails_the_replay(two, capsys):
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), FakeAuth(refuse_memberships=True))
    assert run(source, target, apply=True) == 1
    assert "HTTP 409" in capsys.readouterr().err


def test_target_only_entries_are_reported_and_left_alone(two, capsys):
    legacy = FakeAuth({"legacy": ({"old_permission"}, {"old-user"})}, strict=False)
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), legacy)
    assert run(source, target) == 0
    out = capsys.readouterr().out
    assert "left alone on the target" in out and "legacy" in out
    assert legacy.roles["legacy"] == {"permissions": {"old_permission"}, "members": {"old-user"}}
    assert writes(legacy) == []


def test_key_backed_users_under_strict_are_flagged(two, capsys):
    source, target = two(FakeAuth(SOURCE_ROLES, strict=True, user_keys={"user-a": 1}), FakeAuth(strict=True))
    assert run(source, target) == 0
    out = capsys.readouterr().out
    assert "WARNING: strict_users is on; these users hold keys on the source only: user-a" in out


def test_no_strict_warning_when_strict_is_off(two, capsys):
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False, user_keys={"user-a": 1}), FakeAuth())
    assert run(source, target) == 0
    assert "WARNING" not in capsys.readouterr().out


def test_an_empty_source_is_refused(two, capsys):
    source, target = two(FakeAuth(), FakeAuth())
    assert run(source, target) == 1
    assert "is empty; refusing to copy nothing" in capsys.readouterr().err


def test_different_fingerprints_are_refused(two, capsys):
    source, target = two(FakeAuth(SOURCE_ROLES, forced_fingerprint="aaaa"), FakeAuth(forced_fingerprint="bbbb"))
    assert run(source, target) == 1
    assert "different namespace fingerprints" in capsys.readouterr().err


def test_429_and_5xx_are_retried(two):
    target_state = FakeAuth()
    source_state = FakeAuth(SOURCE_ROLES, strict=False)
    target_state.failures[("GET", "/api/roles")] = [429]
    source_state.failures[("GET", "/api/members/owner")] = [500, 503]
    source, target = two(source_state, target_state)
    assert run(source, target) == 0
    assert target_state.calls.count(("GET", "/api/roles")) == 2
    assert source_state.calls.count(("GET", "/api/members/owner")) == 3


def test_an_http_date_retry_after_falls_back_to_backoff(two, monkeypatch):
    sleeps: list = []
    monkeypatch.setattr(replay.time, "sleep", sleeps.append)
    target_state = FakeAuth()
    target_state.failures[("GET", "/api/roles")] = [429]
    target_state.retry_after = "Sun, 13 Dec 2026 13:00:00 GMT"
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), target_state)
    assert run(source, target) == 0
    assert sleeps == [1.0]
    assert replay.retry_delay({"Retry-After": "7"}, 0) == 7.0
    assert replay.retry_delay({}, 3) == 8.0


def test_a_retry_gives_up_after_five_attempts(two, capsys):
    target_state = FakeAuth()
    target_state.failures[("GET", "/api/roles")] = [500] * 6
    source, target = two(FakeAuth(SOURCE_ROLES, strict=False), target_state)
    assert run(source, target) == 1
    assert "HTTP 500" in capsys.readouterr().err
    assert target_state.calls.count(("GET", "/api/roles")) == 6


def test_a_missing_key_exits_two(monkeypatch, capsys):
    monkeypatch.delenv(replay.KEY_VARIABLE, raising=False)
    assert replay.main(["--source", "http://127.0.0.1:1", "--target", "http://127.0.0.1:1"]) == 2
    assert replay.KEY_VARIABLE in capsys.readouterr().err
