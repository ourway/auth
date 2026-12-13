import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

KEY_VARIABLE = "AUTH_REPLAY_CLIENT_KEY"


class ReplayError(Exception):
    pass


class Instance:
    def __init__(self, base: str, key: str, label: str):
        self.base = base.rstrip("/")
        self.key = key
        self.label = label
        self.requests = 0

    def call(self, method: str, path: str, body: object = None) -> dict:
        data = None if body is None else json.dumps(body).encode()
        headers = {"Authorization": f"Bearer {self.key}", "Cache-Control": "no-cache", "Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        for attempt in range(6):
            self.requests += 1
            request = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    return dict(json.load(response))
            except urllib.error.HTTPError as error:
                payload = error.read()[:400].decode(errors="replace")
                if error.code == 429 or error.code >= 500:
                    if attempt < 5:
                        time.sleep(retry_delay(error.headers, attempt))
                        continue
                raise ReplayError(f"{self.label} {method} {path}: HTTP {error.code} {payload}") from None
            except (urllib.error.URLError, TimeoutError, OSError) as error:
                if attempt < 5:
                    time.sleep(2 ** attempt)
                    continue
                raise ReplayError(f"{self.label} {method} {path}: {type(error).__name__}") from None
        raise ReplayError(f"{self.label} {method} {path}: retries exhausted")


def quote(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def retry_delay(headers, attempt: int) -> float:
    value = headers.get("Retry-After")
    try:
        return min(30.0, float(value)) if value is not None else 2.0 ** attempt
    except ValueError:
        return 2.0 ** attempt


def snapshot(instance: Instance) -> dict:
    summary = instance.call("GET", "/api/namespace")["data"]
    settings = instance.call("GET", "/api/settings")["data"]
    roles = {}
    for entry in instance.call("GET", "/api/roles")["result"]:
        role = entry["role"]
        permissions = instance.call("GET", f"/api/role_permissions/{quote(role)}")["data"]
        members = instance.call("GET", f"/api/members/{quote(role)}")["result"]
        roles[role] = {
            "description": entry.get("description"),
            "permissions": sorted(p["name"] for p in permissions),
            "members": sorted(m["user"] for m in members),
        }
    return {"summary": summary, "strict_users": bool(settings.get("strict_users")), "roles": roles}


def triples(state: dict, excluded: set) -> tuple:
    roles = set(state["roles"])
    permissions = {(r, p) for r, v in state["roles"].items() for p in v["permissions"]}
    members = {(r, u) for r, v in state["roles"].items() for u in v["members"] if u not in excluded}
    return roles, permissions, members


def plan(source: dict, target: dict, excluded: set) -> dict:
    s_roles, s_perms, s_members = triples(source, excluded)
    t_roles, t_perms, t_members = triples(target, set())
    return {
        "roles": sorted(s_roles - t_roles),
        "permissions": sorted(s_perms - t_perms),
        "memberships": sorted(s_members - t_members),
        "target_only_roles": sorted(t_roles - s_roles),
        "target_only_permissions": sorted(t_perms - s_perms),
        "target_only_memberships": sorted(t_members - s_members),
    }


def counts(state: dict, excluded: set) -> str:
    roles, perms, members = triples(state, excluded)
    users = {u for _, u in members}
    return f"{len(roles)} roles, {len(perms)} role permissions, {len(members)} memberships, {len(users)} users"


def user_key_counts(instance: Instance, users: set) -> dict:
    return {u: instance.call("GET", f"/api/apikeys/user/{quote(u)}")["data"]["count"] for u in sorted(users)}


def strict_warning(source: dict, excluded: set, on_source: dict, on_target: dict) -> list:
    if not source["strict_users"]:
        return []
    users = {u for _, u in triples(source, excluded)[2]}
    return sorted(u for u in users if on_source.get(u) and not on_target.get(u))


def report(source: dict, target: dict, excluded: set, todo: dict, on_source: dict, on_target: dict) -> None:
    print(f"fingerprint  source {source['summary']['fingerprint']}  target {target['summary']['fingerprint']}")
    print(f"strict_users source {source['strict_users']}  target {target['strict_users']}")
    print(f"source: {counts(source, excluded)} (excluding {sorted(excluded) or 'nobody'})")
    print(f"target: {counts(target, set())}")
    for role, info in sorted(source["roles"].items()):
        members = [u for u in info["members"] if u not in excluded]
        print(f"  {role}: {len(info['permissions'])} permissions, {len(members)} members")
    for name in ("roles", "permissions", "memberships"):
        print(f"to add, {name}: {len(todo[name])}")
        for item in todo[name]:
            print(f"  + {item if isinstance(item, str) else ' '.join(item)}")
    for name in ("target_only_roles", "target_only_permissions", "target_only_memberships"):
        if todo[name]:
            print(f"left alone on the target, {name}: {todo[name]}")
    described = {r: v["description"] for r, v in source["roles"].items() if v["description"]}
    if described:
        print(f"role descriptions the API cannot set, not copied: {described}")
    print("per-user API keys (hashed, cannot be copied), source and target counts:")
    for user in on_source:
        print(f"  {user}: source {on_source[user]}, target {on_target[user]}")
    stranded = strict_warning(source, excluded, on_source, on_target)
    if stranded:
        print(f"WARNING: strict_users is on; these users hold keys on the source only: {', '.join(stranded)}")
        print("  Under strict, every permission check for them denies on the target until a key is issued there.")


def apply(target: Instance, source_state: dict, todo: dict) -> None:
    strict = bool(target.call("GET", "/api/settings")["data"].get("strict_users"))
    if todo["memberships"] and strict:
        target.call("PUT", "/api/settings", {"strict_users": False})
        strict = False
        print("target strict_users set to false for the replay: under strict, a membership for a user "
              "with no live key is refused, and the replayed users have no keys here yet")
    for role in todo["roles"]:
        if target.call("POST", f"/api/role/{quote(role)}")["result"] is not True:
            raise ReplayError(f"target refused role {role}")
    for role, permission in todo["permissions"]:
        if target.call("POST", f"/api/permission/{quote(role)}/{quote(permission)}")["result"] is not True:
            raise ReplayError(f"target refused permission {role}/{permission}")
    for role, user in todo["memberships"]:
        if target.call("POST", f"/api/membership/{quote(user)}/{quote(role)}")["result"] is not True:
            raise ReplayError(f"target refused membership {user} in {role}")
    if strict != source_state["strict_users"]:
        target.call("PUT", "/api/settings", {"strict_users": source_state["strict_users"]})
        print(f"target strict_users set to {source_state['strict_users']}, as on the source")


def is_empty(state: dict) -> bool:
    summary = state["summary"]
    return not (summary["roles"] or summary["permissions"] or summary["memberships"] or summary["api_keys"])


def main(argv: list) -> int:
    parser = argparse.ArgumentParser(description="Copy one auth namespace's roles, permissions and memberships.")
    parser.add_argument("--source", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--exclude-user", action="append", default=[])
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    key = os.environ.get(KEY_VARIABLE, "").strip()
    if not key:
        print(f"replay: set {KEY_VARIABLE} to the namespace's client key", file=sys.stderr)
        return 2
    excluded = set(args.exclude_user)
    source, target = Instance(args.source, key, "source"), Instance(args.target, key, "target")
    try:
        source_state, target_state = snapshot(source), snapshot(target)
        if source_state["summary"]["fingerprint"] != target_state["summary"]["fingerprint"]:
            raise ReplayError("source and target report different namespace fingerprints")
        if is_empty(source_state):
            raise ReplayError(
                f"the source namespace {source_state['summary']['fingerprint']} is empty; "
                f"refusing to copy nothing. That is the wrong client key, or a key never used here."
            )
        todo = plan(source_state, target_state, excluded)
        users = {u for _, u in triples(source_state, set())[2]}
        report(source_state, target_state, excluded, todo,
               user_key_counts(source, users), user_key_counts(target, users))
        if not args.apply:
            print("dry run: nothing written. Add --apply to write the additions above.")
            return 0
        apply(target, source_state, todo)
        after = snapshot(target)
        remaining = plan(source_state, after, excluded)
        print(f"target after: {counts(after, set())}, strict_users {after['strict_users']}")
        if remaining["roles"] or remaining["permissions"] or remaining["memberships"]:
            raise ReplayError(f"target still differs from the source: {remaining}")
        if after["strict_users"] != source_state["strict_users"]:
            raise ReplayError("target strict_users does not match the source")
    except ReplayError as error:
        print(f"replay: FAILED: {error}", file=sys.stderr)
        return 1
    print(f"replay: target matches the source. Requests: source {source.requests}, target {target.requests}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
