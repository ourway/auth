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

## Copying a namespace into a fresh instance

`scripts/replay_namespace.py` (stdlib only) copies one namespace's roles,
role permissions, memberships and the `strict_users` setting from a source
instance to a target, using the same client key on both sides. The key's first
use on the target creates its namespace, and the script refuses to run if the
two sides report different fingerprints or the source is empty.

    AUTH_REPLAY_CLIENT_KEY=<client key> .venv/bin/python scripts/replay_namespace.py \
        --source https://auth.rodmena.co.uk --target http://127.0.0.1:8110 \
        --exclude-user svc_owner

That is the dry run: it prints every addition, every entry the target has and
the source does not (which it leaves alone), and user API key counts on the
source. Add `--apply` to write. While adding memberships under `strict_users`
it turns the setting off and restores the source's value afterwards, then
re-reads the target and fails unless everything matches. It never deletes,
and it never copies user API keys: only their hashes exist, so keys have to be
reissued on the target.

## vm-2 nginx

`deploy/vm2/auth.conf` and `deploy/vm2/auth-common.inc` are reference copies
of the live FreeBSD files at `/usr/local/etc/nginx/conf.d/`. They are edited
on the host and reloaded there; the release never writes them. `auth.conf`
holds the three server blocks (auth.rodmena.co.uk, .app and .com) and
`auth-common.inc` the shared headers, the per-IP rate-limit location and the
proxy settings. `deploy/auth.rodmena.app.conf` is the older single-vhost
Certbot-era copy, kept for reference only.
