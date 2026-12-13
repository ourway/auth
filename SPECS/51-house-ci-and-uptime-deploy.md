# 51. House CI on ci.rodmena.co.uk and pull-deploy to the uptime host

Ticket: issuedb #51. Infra ticket: #325.

Infra is moving auth onto the uptime host (de-nuremberg-netcup-vps-linux-2c4g-uptime, Debian 13, Python 3.13.5). The director wants every install there to come from CI. The repository moved to Codebase, and ci.rodmena.co.uk registered `rodmena-limited/auth` on branch main. The deploy contract was agreed with ci-conductor (message 01M9PSTW8FBEHA6KY1XPJ2MKQ4) and infra (commit 5466abb, `rodmena-deploy@auth.service`).

## EARS spec

- When a commit is pushed to Codebase main, CI (ci.rodmena.co.uk) shall run ruff, mypy, the sqlite suite and the PostgreSQL suite with migretti on Python 3.13, and shall fail the pipeline if any of them fails or if the PostgreSQL suite reports a skip.
- The PostgreSQL suite in CI shall run as a role with NOSUPERUSER and NOBYPASSRLS, and the gate shall fail before any test runs if that role can bypass row-level security.
- When every gate job on main has passed, the release job shall produce exactly one artifact, release.tar.gz, containing regular files and directories only, with no secrets.
- The release artifact shall provide `deploy/build-venv <venvs-root>`, which builds or reuses a dependency-only venv named after the lock file's hash, ends with an OSV check of the installed set, prints the venv path as its last stdout line, and exits 0 (ready), 75 (transient) or another code (refused).
- The release artifact shall provide `deploy/install`, which, run as user auth from the release directory with `./.venv`, applies migretti migrations (apply, then verify) and provisions 6 months of audit_log partitions, and exits non-zero on any failure. It shall finish within the 900 s limit set by infra.
- The release artifact shall carry reviewed copies `deploy/uptime/auth.service` (WorkingDirectory=/srv/auth/current, bind 127.0.0.1:8110, 3 workers, MemoryMax=400M) and `deploy/uptime/auth-audit-partitions.timer`, byte-identical to what infra installs.
- If the lock file cannot install on Python 3.13 or the OSV check reports an advisory, then the release job shall fail and no artifact shall be published.
- When the release job succeeds, it shall also publish sbom.cdx.json describing exactly the distributions installed in the release's venv, and shall fail if any installed distribution is not pinned with a sha256 in deploy/uptime/requirements.txt.
- Migrations shall be forward-only, because a force push of an older commit makes that commit deployable.
- The release artifact shall carry `scripts/replay_namespace.py`, which copies one namespace's roles, role permissions, memberships and strict_users setting from a source URL to a target URL, taking the client key from `AUTH_REPLAY_CLIENT_KEY` and never from argv.
- If the replay runs without `--apply`, then it shall print every addition it would make and every entry that exists only on the target, and shall write nothing.
- When the replay adds memberships and the target has strict_users on, it shall set strict_users off first and restore the source's strict_users value after the writes, because under strict a membership for a user with no live key is refused.
- If the source and target report different namespace fingerprints, or the source namespace is empty, then the replay shall fail before writing anything, because either case means the wrong client key and an empty copy that would otherwise report success.
- The replay shall never delete anything on the target, and shall fail unless every write returns success.
- When `--apply` finishes, the replay shall re-read the target through the API and fail unless roles, permissions, memberships and strict_users equal the source's, excluding users named with `--exclude-user`.
- The replay shall retry a 429 honouring Retry-After and a 5xx with backoff, and shall fail after six attempts. No throughput threshold applies; it runs once, interactively, on the host.
- The release check shall run the replay against the served instance and fail unless it finds no drift and leaves the instance unchanged.

## Delivery

1. First push: `.rodmena/ci.yml` with the gate jobs (quality, tests, postgres) and `scripts/ci_postgres.py`. The lock moves mypy from 2.3.1 to 2.4.1 (with its own dependencies ast-serialize 0.13.1 and librt 0.16.0). On Python 3.12 and later the lock resolves `deprecated` 3.0.0, whose `sphinx.py` uses a `type` statement, and mypy 2.3.1 stops on it with a syntax error when targeting 3.10. A newer `deprecated` (3.0.1) does not help. mypy 2.4.1 does.
2. Second push: the release job, `deploy/uptime/requirements.txt` (the hashed export of `uv.lock` with the `c`, `migrations` and `server` extras), `deploy/build-venv`, `deploy/install`, and three reviewed units (`auth.service`, `auth-audit-partitions.service`, `auth-audit-partitions.timer`). Infra added the partition service to its compare list (infra dc20fef).
3. The release job also publishes `sbom.cdx.json`: CycloneDX 1.5 listing the distributions installed in the venv that the release check built, each with every sha256 the lock allows, plus auth as the application component with the tarball's sha256 and the git sha. The lock is universal, so it pins packages the uptime host never installs (greenlet, sqlalchemy 2.0.54 for Python below 3.11, tzdata on Windows), and the SBOM leaves them out. An installed package the lock does not pin fails the job. ci-conductor proposed (2b, 01M9PW9GZ8QBWWR6E2ETHWY829) that CI's conductor registers each release and this SBOM in provenance when main goes green. If the director prefers per-repo registration, auth adds a job on a `uk` node with `PROVENANCE_API_KEY` instead. The director ruled on 2026-12-13 that a sha with no provenance release does not deploy.
4. Fourth push, at infra's request (01M9QMH2WW4S56ZCQD296ACMFG): `scripts/replay_namespace.py` ships in the release so infra copies one namespace from auth.rodmena.co.uk to the host. Same key on both sides, because the namespace fingerprint is `sha256(client_key)[:12]` and the target's namespace is created by the key's first use. User API keys are stored hashed and cannot be copied; the script reports their counts and names no values. `ci_release_check.py` runs the script against the instance it just served, with `--apply`, and fails unless it reports no drift.

## Technical problems

1. Gate parity with the GitHub workflow on a new runner and Python 3.13.
2. A reproducible, hash-locked dependency set for Linux/py3.13, separate from vm-2's FreeBSD/py3.12 lock (`deploy/requirements-vm2.txt`).
3. An unprivileged install that fits the contract above.

## Solution domains

- CI: house CI (`.rodmena/ci.yml`, image ci-python:3.13, postgres:18 service). GitHub Actions is excluded by house rule.
- Locking: `uv export` with hashes, installed with `pip --require-hashes --no-deps`, the pattern `rebuild_venv.sh` already uses on vm-2.
- Migrations: migretti, the house standard.

## Alternatives

- Who builds the venv: the poller's `deploy-auth` user [CHOSEN] or user `auth` in a sibling directory [REJECTED: the service user could write the code it then executes].
- What the venv holds: dependencies only, with auth run from the release directory [CHOSEN], or auth installed into the venv [REJECTED: a code-only release could no longer reuse the venv].
- Migration role: the app role, which owns the tables under FORCE RLS [CHOSEN for now], or a separate migrate role [DEFERRED: needs the table ownership reworked under RLS, so it gets its own ticket].
- PostgreSQL test database name: `auth_test` [CHOSEN], because the test conftest only accepts `auth_test` and `postgres_test`. `auth_ci` was tried first and every test refused to run.
- Release layout: the wheel unpacked into the release directory, including `auth-<version>.dist-info` [CHOSEN], so `importlib.metadata.version("auth")` reports the real version when auth runs from the release directory, or the source tree copied in [REJECTED: auth would report 0.0.0.dev0 on /docs and /llms.txt, and the files would differ from the published package].
- OSV check: stdlib-only query to api.osv.dev's querybatch inside build-venv [CHOSEN, kept until the provenance gate has blocked a known-bad release on the uptime host], or pip-audit in the venv [REJECTED: adds a package that the check itself would need to vouch for]. pip is removed from the venv after install, so the check covers only what auth runs.
- gunicorn pid file: `--pid /run/auth/gunicorn.pid` with RuntimeDirectory=auth [CHOSEN], because gunicorn_config.py names a path under a developer home directory that user auth cannot write.
- Worker count against memory: 3 workers with MemoryMax=400M [CHOSEN by infra on 2026-12-13] or 2 workers with 300M [REJECTED]. vm-2 measured 89 to 92 MB RSS per process. Infra asked for memory.current and memory.peak after the first release so the cap can be lowered.
