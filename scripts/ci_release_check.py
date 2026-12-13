import json
import os
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

CHECKOUT = Path(__file__).resolve().parent.parent
UNIT_ROOT = "/srv/auth/current"
UNIT_BIND = "127.0.0.1:8110"
UNIT_PID = "/run/auth/gunicorn.pid"
TEST_SETTINGS = {
    "AUTH_DATABASE_TYPE": "postgresql",
    "AUTH_DATABASE_SCHEMA": "auth_rbac",
    "AUTH_ENABLE_ENCRYPTION": "true",
    "AUTH_ENCRYPTION_KEY": "ci-release-encryption-key-not-a-real-secret",
    "AUTH_AUDIT_PEPPER": "ci-release-audit-pepper-not-a-real-secret",
    "AUTH_JWT_SECRET_KEY": "ci-release-jwt-secret-not-a-real-secret",
    "AUTH_STRICT_USERS_DEFAULT": "true",
}
PREPARE = (
    "import os, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import ci_postgres as c\n"
    "url = os.environ['PG_SUPER_URL'].replace('postgresql+psycopg://', 'postgresql://')\n"
    "c.prepare(url)\n"
    "if c.role_can_bypass(url):\n"
    "    sys.exit('the release check role can bypass row-level security')\n"
    "print(c.with_parts(url, c.ROLE, c.ROLE_PASSWORD, c.DB))\n"
)
INSTALLED = (
    "import importlib.metadata as m, json\n"
    "print(json.dumps(sorted({(d.metadata['Name'], d.version) for d in m.distributions()})))\n"
)


def fail(message: str) -> None:
    print(f"release-check: FAILED: {message}", file=sys.stderr, flush=True)
    sys.exit(1)


def say(message: str) -> None:
    print(f"release-check: {message}", flush=True)


def clean_env(work: Path, **extra: str) -> dict:
    base = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(work / "home"), "LANG": "C.UTF-8"}
    if os.environ.get("TMPDIR"):
        base["TMPDIR"] = os.environ["TMPDIR"]
    return {**base, **extra}


def unit_lines(path: Path, key: str) -> list:
    return [line.split("=", 1)[1] for line in path.read_text().splitlines() if line.startswith(key + "=")]


def unit_command(path: Path, release: Path, port: int, pidfile: Path) -> list:
    (line,) = unit_lines(path, "ExecStart")
    swapped = line.replace(UNIT_ROOT, str(release)).replace(UNIT_BIND, f"127.0.0.1:{port}")
    return shlex.split(swapped.replace(UNIT_PID, str(pidfile)))


def build_venv(release: Path, venvs: Path, work: Path) -> Path:
    paths = []
    for attempt in ("build", "reuse"):
        started = time.monotonic()
        done = subprocess.run([str(release / "deploy" / "build-venv"), str(venvs)], env=clean_env(work),
                              capture_output=True, text=True, timeout=900)
        sys.stderr.write(done.stderr)
        if done.returncode != 0:
            fail(f"build-venv ({attempt}) exited {done.returncode}")
        path = Path(done.stdout.strip().splitlines()[-1])
        if path.parent != venvs.resolve() or not (path / "bin" / "python").exists():
            fail(f"build-venv printed {path}, not a venv directly under {venvs}")
        say(f"build-venv {attempt}: {path.name} in {time.monotonic() - started:.1f}s")
        paths.append(path)
    if paths[0] != paths[1]:
        fail(f"a second build-venv gave {paths[1]}, not the reused {paths[0]}")
    (release / ".venv").symlink_to(paths[0])
    return paths[0]


def http(method: str, url: str, headers: dict | None = None) -> tuple:
    request = urllib.request.Request(url, method=method, headers={"Cache-Control": "no-cache", **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def wait_ready(base: str, server: subprocess.Popen) -> None:
    for _ in range(60):
        if server.poll() is not None:
            fail(f"gunicorn exited {server.returncode} before answering")
        try:
            if http("GET", f"{base}/health")[0] == 200:
                return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1)
    fail("gunicorn did not answer /health within 60 s")


def replay_self_check(base: str, release: Path, work: Path, client_key: str) -> None:
    command = [str(release / ".venv" / "bin" / "python"), "-I", str(release / "scripts" / "replay_namespace.py"),
               "--source", base, "--target", base, "--apply"]
    done = subprocess.run(command, env=clean_env(work, AUTH_REPLAY_CLIENT_KEY=client_key),
                          capture_output=True, text=True, timeout=120)
    if done.returncode != 0 or "target matches the source" not in done.stdout:
        fail(f"replay_namespace against the served instance exited {done.returncode}: "
             f"{(done.stdout + done.stderr)[-2000:]}")
    say("replay_namespace read the served instance, found no drift, and left it unchanged")


def exercise(base: str, version: str, release: Path, work: Path) -> None:
    for path in ("/health", "/readyz"):
        get_status, _ = http("GET", base + path)
        head_status, head_body = http("HEAD", base + path)
        if get_status != 200 or head_status != 200 or head_body:
            fail(f"{path}: GET {get_status}, HEAD {head_status} with {len(head_body)} body bytes")
        say(f"{path}: GET 200, HEAD 200")
    status, body = http("GET", base + "/llms.txt")
    if status != 200 or version.encode() not in body:
        fail(f"/llms.txt answered {status} without version {version}")
    say(f"/llms.txt names version {version}")
    client_key = str(uuid.uuid4())
    key = {"Authorization": f"Bearer {client_key}"}
    role = f"release_check_{uuid.uuid4().hex[:8]}"
    created, body = http("POST", f"{base}/api/role/{role}", key)
    listed, roles = http("GET", f"{base}/api/roles", key)
    if created not in (200, 201) or listed != 200 or role.encode() not in roles:
        fail(f"role round trip: POST {created} {body[:200]!r}, GET {listed} {roles[:200]!r}")
    other, others = http("GET", f"{base}/api/roles", {"Authorization": f"Bearer {uuid.uuid4()}"})
    if other != 200 or role.encode() in others:
        fail(f"another namespace sees the role: GET {other} {others[:200]!r}")
    say("role written and read back in one namespace, absent from another")
    replay_self_check(base, release, work, client_key)


def serve(release: Path, work: Path, env: dict, version: str) -> None:
    unit = release / "deploy" / "uptime" / "auth.service"
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    pidfile = work / "gunicorn.pid"
    defaults = dict(item.split("=", 1) for item in unit_lines(unit, "Environment"))
    log = open(work / "gunicorn.log", "w")
    server = subprocess.Popen(unit_command(unit, release, port, pidfile), cwd=release, env={**defaults, **env},
                              stdout=log, stderr=subprocess.STDOUT)
    try:
        wait_ready(f"http://127.0.0.1:{port}", server)
        exercise(f"http://127.0.0.1:{port}", version, release, work)
    except SystemExit:
        log.flush()
        sys.stderr.write((work / "gunicorn.log").read_text()[-6000:])
        raise
    finally:
        if server.poll() is None:
            master = int(pidfile.read_text()) if pidfile.exists() else server.pid
            os.kill(master, signal.SIGTERM)
            server.wait(timeout=30)
        log.close()


def main(argv: list) -> int:
    if len(argv) != 1:
        fail("usage: python3 scripts/ci_release_check.py <release.tar.gz>")
    super_url = os.environ.get("PG_SUPER_URL") or os.environ.get("DATABASE_URL") or ""
    if not super_url:
        fail("PG_SUPER_URL or DATABASE_URL must name a superuser connection")
    work = Path(os.environ.get("TMPDIR", "/tmp"), "auth-release-check")
    shutil.rmtree(work, ignore_errors=True)
    (work / "home").mkdir(parents=True)
    release = work / "releases" / os.environ.get("CI_COMMIT", "local")
    with tarfile.open(argv[0]) as tar:
        tar.extractall(release, filter="data")
    version = next(release.glob("auth-*.dist-info")).name[len("auth-"):-len(".dist-info")]
    venvs = work / "venvs"
    venvs.mkdir()
    venv = build_venv(release, venvs, work)
    listing = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", INSTALLED], capture_output=True, text=True)
    if listing.returncode != 0:
        fail(f"listing the venv's distributions: {listing.stderr[-2000:]}")
    (work / "installed.json").write_text(listing.stdout)
    say(f"{len(json.loads(listing.stdout))} installed distributions written to {work / 'installed.json'}")
    app_url = subprocess.run([str(venv / "bin" / "python"), "-I", "-c", PREPARE, str(CHECKOUT / "scripts")],
                             env=clean_env(work, PG_SUPER_URL=super_url), capture_output=True, text=True)
    if app_url.returncode != 0:
        fail(f"preparing the database: {app_url.stderr[-2000:]}")
    env = clean_env(work, AUTH_DATABASE_URL=app_url.stdout.strip(), **TEST_SETTINGS)
    if "sslmode" not in env["AUTH_DATABASE_URL"]:
        env["PGSSLMODE"] = "prefer"
    install_env = {**env, "PATH": f"{release / '.venv' / 'bin'}:{env['PATH']}", "HOME": "/tmp"}
    for attempt in ("first", "second"):
        if subprocess.run([str(release / "deploy" / "install")], cwd=release, env=install_env).returncode != 0:
            fail(f"deploy/install failed on the {attempt} run")
        say(f"deploy/install {attempt} run: exit 0")
    timer_unit = release / "deploy" / "uptime" / "auth-audit-partitions.service"
    partitions = subprocess.run(unit_command(timer_unit, release, 0, work / "unused.pid"), cwd=release, env=env)
    if partitions.returncode != 0:
        fail(f"the partition unit's command exited {partitions.returncode}")
    say("auth-audit-partitions.service command: exit 0")
    serve(release, work, env, version)
    say(f"auth {version} installed and served from the release as the uptime units run it")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
