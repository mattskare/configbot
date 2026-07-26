# configbot

A GitOps control plane for self-hosted configuration files.

You keep your Docker compose files, `.env` files, and assorted `/etc` configs in
a git repo. configbot runs in a Proxmox LXC, renders them (pulling secrets from
Bitwarden Secrets Manager at render time), shows you exactly what would change on
each host, and applies it when you press the button.

```
 git repo  ──push──▶  configbot (LXC)  ──ssh──▶  docker hosts
 (truth)              plan · diff · apply        proxmox nodes
                            ▲                    linux boxes
                            │
                        you approve
```

## What it does

- **Git is the source of truth.** Edit configs in your repo; configbot pushes
  them out. Files edited directly on a host show up as drift on the next plan.
- **Plan before apply, always.** Every commit produces a diff. Nothing touches a
  host until you approve it.
- **Secrets never hit configbot's disk.** Templates call `secret("bws://…")`;
  the value is resolved in memory at apply time and written straight to the
  target. Diffs and the database only ever hold a redacted placeholder.
- **Writes are bounded.** Each host declares which path prefixes configbot may
  write to. Anything else is rejected at plan time *and* again immediately
  before the write.

## Requirements

- A Debian 13 LXC (or any systemd host) with Python 3.12+
- A git repo your LXC can clone
- Bitwarden Secrets Manager, or `secret_backend = "env"` to start without it

## Install

Inside the LXC, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/mattskare/configbot/main/deploy/install.sh | bash
```

The script installs the service account, builds the venv, applies the database
schema, and installs the systemd unit. It then prints the remaining steps —
configuring `/etc/configbot/config.toml`, creating a deploy key, and setting a
web password. It does not start the service until you have done those.

To develop locally instead:

```bash
uv sync
uv run configbot doctor
```

## Your config repo

configbot reads a repo laid out like this:

```
inventory/
  hosts.yaml          # every host, and what configbot may write on it
  groups.yaml         # optional: vars shared by tag
bundles/
  jellyfin/
    bundle.yaml       # target host, files, post-apply actions
    docker-compose.yml.j2
    env.j2
```

A working example lives in [`examples/config-repo/`](examples/config-repo).

### `inventory/hosts.yaml`

```yaml
hosts:
  - id: dockerhost1
    kind: linux                 # linux | proxmox
    address: 10.0.0.20
    user: root
    ssh_key_secret: bws://ssh-keys/dockerhost1
    allowed_paths: [/opt/stacks]   # configbot may write nowhere else
    tags: [docker, prod]
    vars:
      timezone: America/Chicago
```

`allowed_paths` is the safety boundary. A bundle whose destination falls outside
it fails the plan — it never reaches a connection. Matching is component-wise, so
an allowlist of `/opt/stacks` does **not** permit `/opt/stacks-evil`.

### `bundles/<name>/bundle.yaml`

```yaml
name: jellyfin
host: dockerhost1          # or `hosts: [a, b]`, or `tags: [docker]`

vars:
  media_path: /mnt/media

files:
  - src: docker-compose.yml.j2
    dest: /opt/stacks/jellyfin/docker-compose.yml
    mode: "0644"
  - src: env.j2
    dest: /opt/stacks/jellyfin/.env
    mode: "0600"
    contains_secrets: true   # suppresses the line diff in the UI

actions:
  - name: bring up the stack
    run: docker compose -f /opt/stacks/jellyfin/docker-compose.yml up -d
    when_changed: ["*"]      # globs over this bundle's dest paths
    timeout: 300
```

Actions only run when something they watch actually changed, so a reconcile loop
does not restart your services every minute.

### Templates

Jinja2, with `host`, `bundle`, `vars`, `hosts` (the whole inventory), and a
`secret()` function:

```jinja
TZ={{ vars.timezone }}
API_KEY={{ secret("bws://homelab/jellyfin-api-key") }}
```

Variables merge group → host → bundle, later winning. Undefined variables are a
hard error: a typo fails the plan rather than rendering an empty value into a
live config. Set `template: false` on a file to copy it byte-for-byte instead.

## How secrets are handled

Every file is rendered **twice**:

| Pass | `secret()` returns | Where it goes |
|---|---|---|
| redacted | `«secret:bws://homelab/api-key»` | the diff, the UI, the database |
| real | the actual value | memory only, then straight to the host over SFTP |

Change detection uses a SHA-256 of the *real* render, so rotating a secret still
shows up as a change — but the hash is not reversible and is safe to store. The
rendered value is wrapped in a type whose `repr()` is `<Sensitive: redacted>`, so
it cannot leak into a log line or a traceback.

If the secret backend is unreachable, plans and applies **fail closed**. An empty
`API_KEY=` in a live config is worse than no deploy.

## Day to day

```bash
configbot repo validate ./my-config-repo   # parse and check, offline
configbot render --bundle jellyfin         # redacted preview
configbot plan --diff                      # read every host, change nothing
configbot apply 7                          # apply plan #7
configbot doctor                           # check the local setup
```

Or use the web UI on port 8080: dashboard, per-file diffs, an Apply button, and a
live run log.

### Safety properties

- Apply consumes a **plan id**. Before writing anything it re-renders, re-fetches
  secrets, and compares hashes against the plan you approved. If a commit landed
  or a secret rotated in between, it refuses and asks you to re-plan. The diff you
  approved is the change that lands.
- Writes are atomic: temp file in the same directory, `chmod`/`chown`, then
  `rename()`. A running service never sees a truncated config.
- The previous version is kept on the host as `<path>.configbot-bak-<timestamp>`
  (five by default; `backup_retain = 0` disables it).
- Files that leave the repo are reported as **orphans**, not deleted, unless the
  bundle sets `prune: true`.
- Proxmox hosts are never auto-applied, regardless of configuration.

### Rolling back

Revert the commit and apply again. The backup files on each host are the
belt-and-braces copy if you need the exact previous bytes.

## Webhooks

Set `CONFIGBOT_WEBHOOK_SECRET` and point your forge at `POST /api/webhook`.
Signatures are verified (`X-Hub-Signature-256`, HMAC-SHA256); unsigned requests
are rejected. It only nudges the poll loop early — it cannot trigger an apply.

## Security notes

- **There is no default password.** Until `configbot user set-password` runs, the
  UI cannot be signed into.
- The LXC holds your git deploy key, your Bitwarden access token, and SSH access
  to every managed host. **Back up `/etc/configbot` and `/var/lib/configbot`
  together, and treat that backup as secret material.**
- Serve it over HTTPS (a reverse proxy is fine) and set `cookie_secure = true`.
  Over plain HTTP the session cookie is sent in the clear.
- Unknown SSH host keys are pinned on first use into `<data_dir>/known_hosts`.
  Once every host is enrolled, set `strict_host_keys = true` so an unexpected key
  becomes a hard failure.
- The systemd unit runs unprivileged under `ProtectSystem=strict` with an empty
  capability set.

## Development

```bash
uv sync
uv run pytest             # unit + web tests
uv run ruff check .
uv run mypy
```

Integration tests drive a real Debian sshd in a container and are skipped when
Docker is not running:

```bash
uv run pytest -m integration
```

They cover the batched remote stat, SFTP atomic rename, the backup/prune shell,
and a full plan → apply → drift → re-apply cycle. Point them at throwaway
containers only, never a real host.

## Not implemented

- Synology DSM — deferred; manage it as a generic Linux host over SSH for now
- Multi-user accounts and RBAC (single account plus API tokens)
- Importing existing on-host config into the repo (push only, not pull)
- Creating or destroying Proxmox guests (configbot reads inventory and manages
  files; it does not provision)

## License

MIT
