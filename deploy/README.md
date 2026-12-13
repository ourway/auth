# Deployment reference files

These are reference copies of the production deployment configuration —
they are **not** part of the published `auth` package.

- `auth.service` — systemd unit (the live copy lives at
  `/etc/systemd/system/auth.service`; update it separately after changing
  this file, then `systemctl daemon-reload && systemctl restart auth`).
- `auth.rodmena.app.conf` — nginx vhost for the public endpoint.

Note: `gunicorn_config.py` intentionally stays at the repository root — the
live systemd unit runs gunicorn with `--config gunicorn_config.py` relative
to its `WorkingDirectory`, which is this repository.

## Uptime host (pull deploy from CI)

CI's `release` job builds `release.tar.gz` on every green commit to main
(`scripts/make_release.py`), then builds, installs and serves it the way the
uptime host will (`scripts/ci_release_check.py`). The host's poller fetches
the artifact, runs `deploy/build-venv /srv/auth/venvs` as deploy-auth and
links the printed venv to `releases/<sha>/.venv`. Infra's deploy step then
runs `deploy/install` as user auth with `/etc/auth/auth.env`, switches
`/srv/auth/current` and restarts `auth.service`.

- `deploy/uptime/requirements.txt` is `uv export` of `uv.lock` with the `c`,
  `migrations` and `server` extras. The release job refuses a stale copy and
  prints the command that regenerates it.
- `deploy/build-venv` exits 0 when the venv is ready, 75 when PyPI or OSV
  could not be reached (the poller retries), and 2 when the release must not
  deploy: missing build packages, a failed install, or an OSV advisory.
- `deploy/uptime/auth.service`, `auth-audit-partitions.service` and
  `auth-audit-partitions.timer` must match `/etc/systemd/system/` byte for
  byte, or infra's deploy step refuses the release. Send infra the new bytes
  before merging a change to them.
