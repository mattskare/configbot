#!/usr/bin/env bash
#
# Install configbot into a Debian 13 (trixie) LXC.
#
# Run as root inside the container:
#   curl -fsSL .../install.sh | bash
# or from a checkout:
#   ./deploy/install.sh
#
# Idempotent: safe to re-run to upgrade an existing install.

set -euo pipefail

APP_USER="configbot"
APP_DIR="/opt/configbot"
CONF_DIR="/etc/configbot"
DATA_DIR="/var/lib/configbot"
REPO_URL="${CONFIGBOT_SOURCE_REPO:-https://github.com/mattskare/configbot.git}"
REPO_REF="${CONFIGBOT_SOURCE_REF:-main}"

log()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m warn\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run this as root"
command -v systemctl >/dev/null || die "systemd is required"

log "installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  git ca-certificates curl openssh-client python3 python3-venv

# uv builds the venv and pins the interpreter; it does not need to be on the
# service account's PATH afterwards.
if ! command -v uv >/dev/null; then
  log "installing uv"
  curl -fsSL https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh
fi

if ! id -u "$APP_USER" >/dev/null 2>&1; then
  log "creating the $APP_USER service account"
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin "$APP_USER"
fi

log "creating directories"
install -d -o "$APP_USER" -g "$APP_USER" -m 0750 "$DATA_DIR"
install -d -o root -g "$APP_USER" -m 0750 "$CONF_DIR"
install -d -o root -g root -m 0755 "$APP_DIR"

if [[ -d "$APP_DIR/.git" ]]; then
  log "updating the existing checkout"
  git -C "$APP_DIR" fetch --quiet origin "$REPO_REF"
  git -C "$APP_DIR" reset --quiet --hard FETCH_HEAD
elif [[ -f "$(dirname "$0")/../pyproject.toml" ]]; then
  log "installing from the local checkout"
  cp -a "$(dirname "$0")/../." "$APP_DIR/"
else
  log "cloning $REPO_URL"
  git clone --quiet --branch "$REPO_REF" --depth 1 "$REPO_URL" "$APP_DIR"
fi

log "building the virtualenv"
cd "$APP_DIR"
# --extra bitwarden pulls the Secrets Manager SDK; drop it for the env backend.
uv sync --frozen --no-dev --extra bitwarden 2>/dev/null \
  || uv sync --no-dev --extra bitwarden

if [[ ! -f "$CONF_DIR/config.toml" ]]; then
  log "writing a starter $CONF_DIR/config.toml"
  install -o root -g "$APP_USER" -m 0640 \
    "$APP_DIR/deploy/config.example.toml" "$CONF_DIR/config.toml"
  NEEDS_CONFIG=1
else
  log "keeping the existing $CONF_DIR/config.toml"
  NEEDS_CONFIG=0
fi

if [[ ! -f "$CONF_DIR/env" ]]; then
  cat > "$CONF_DIR/env" <<'EOF'
# Credentials for configbot. Root-owned, mode 0600.
# CONFIGBOT_BWS_ACCESS_TOKEN=
# CONFIGBOT_WEBHOOK_SECRET=
EOF
  chown root:root "$CONF_DIR/env"
  chmod 0600 "$CONF_DIR/env"
fi

log "applying the database schema"
CONFIGBOT_CONFIG_FILE="$CONF_DIR/config.toml" \
  runuser -u "$APP_USER" -- "$APP_DIR/.venv/bin/configbot" db upgrade

log "installing the systemd unit"
install -m 0644 "$APP_DIR/deploy/configbot.service" /etc/systemd/system/configbot.service
systemctl daemon-reload
systemctl enable configbot >/dev/null

cat <<EOF

configbot is installed.

Next steps:

  1. Edit the configuration:
       \$EDITOR $CONF_DIR/config.toml
     At minimum set repo_url, and secret_backend plus bws_organization_id.

  2. Put credentials in $CONF_DIR/env (root-owned, 0600):
       CONFIGBOT_BWS_ACCESS_TOKEN=...
       CONFIGBOT_WEBHOOK_SECRET=...

  3. Create a git deploy key and register its public half with your forge:
       ssh-keygen -t ed25519 -N '' -f $CONF_DIR/deploy_key -C configbot
       chown root:$APP_USER $CONF_DIR/deploy_key && chmod 0640 $CONF_DIR/deploy_key
       cat $CONF_DIR/deploy_key.pub

  4. Create the web account (there is no default password):
       runuser -u $APP_USER -- env CONFIGBOT_CONFIG_FILE=$CONF_DIR/config.toml \\
         $APP_DIR/.venv/bin/configbot user set-password

  5. Check the configuration, then start it:
       runuser -u $APP_USER -- env CONFIGBOT_CONFIG_FILE=$CONF_DIR/config.toml \\
         $APP_DIR/.venv/bin/configbot doctor
       systemctl start configbot
       journalctl -u configbot -f

Back up $CONF_DIR and $DATA_DIR together — between them they hold the deploy
key, the Bitwarden token, and the pinned SSH host keys.
EOF

if [[ "$NEEDS_CONFIG" == "1" ]]; then
  warn "not starting configbot yet — $CONF_DIR/config.toml is still the example."
fi
