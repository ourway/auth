import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit, urlunsplit

import psycopg
from psycopg import sql

DB = "auth_test"
ROLE = "auth_app"
ROLE_PASSWORD = "auth_app_ci_only"


def with_parts(url: str, user: str, password: str, dbname: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    port = f":{parts.port}" if parts.port else ""
    netloc = f"{user}:{password}@{host}{port}"
    return urlunsplit((parts.scheme, netloc, f"/{dbname}", parts.query, ""))


def super_parts(url: str) -> tuple:
    parts = urlsplit(url)
    return parts.username or "postgres", parts.password or ""


def prepare(super_url: str) -> None:
    with psycopg.connect(super_url, autocommit=True) as conn:
        conn.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(DB)))
        conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(ROLE)))
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOBYPASSRLS").format(
                sql.Identifier(ROLE), sql.Literal(ROLE_PASSWORD)
            )
        )
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(sql.Identifier(DB), sql.Identifier(ROLE))
        )


def role_can_bypass(super_url: str) -> bool:
    with psycopg.connect(super_url) as conn:
        row = conn.execute(
            "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = %s", (ROLE,)
        ).fetchone()
    return row is None or bool(row[0])


def skipped_count(report: str) -> int:
    root = ET.parse(report).getroot()
    suites = [root] if root.tag == "testsuite" else list(root)
    return sum(int(s.get("skipped", "0")) for s in suites)


def main() -> int:
    super_url = os.environ.get("PG_SUPER_URL") or os.environ.get("DATABASE_URL")
    if not super_url:
        print("PG_SUPER_URL or DATABASE_URL must name a superuser connection", file=sys.stderr)
        return 2
    super_url = super_url.replace("postgresql+psycopg://", "postgresql://")
    prepare(super_url)
    if role_can_bypass(super_url):
        print(f"{ROLE} can bypass row-level security; the suite would prove nothing", file=sys.stderr)
        return 1
    app_url = with_parts(super_url, ROLE, ROLE_PASSWORD, DB)
    super_user, super_password = super_parts(super_url)
    admin_url = with_parts(super_url, super_user, super_password, DB)
    bindir = os.path.dirname(sys.executable)
    mg_env = {**os.environ, "MG_DATABASE_URL": app_url}
    for step in (["apply"], ["verify"]):
        subprocess.run([os.path.join(bindir, "mg"), *step], env=mg_env, check=True)
    report = os.path.join(os.environ.get("TMPDIR", "/tmp"), "auth-postgres-junit.xml")
    test_env = {
        **os.environ,
        "AUTH_DATABASE_TYPE": "postgresql",
        "AUTH_DATABASE_URL": app_url,
        "AUTH_ADMIN_DATABASE_URL": admin_url,
        "AUTH_POSTGRESQL_URL": "",
        "AUTH_SQLITE_PATH": "",
        "AUTH_DATABASE_SCHEMA": "auth_rbac",
        "AUTH_STRICT_USERS_DEFAULT": "false",
        "AUTH_ENABLE_ENCRYPTION": "true",
        "AUTH_ENCRYPTION_KEY": "ci-encryption-key-not-a-real-secret",
        "AUTH_JWT_SECRET_KEY": "ci-jwt-secret-not-a-real-secret",
        "AUTH_AUDIT_PEPPER": "ci-audit-pepper-not-a-real-secret",
    }
    pytest_cmd = [
        sys.executable, "-m", "pytest", "tests/postgres/", "-m", "postgres",
        "-p", "no:cacheprovider", "-rs", f"--junitxml={report}",
    ]
    status = subprocess.run(pytest_cmd, env=test_env).returncode
    if status != 0:
        return status
    skipped = skipped_count(report)
    if skipped:
        print(f"{skipped} PostgreSQL test(s) skipped, so they verified nothing", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
