#!/usr/bin/env bash
set -Eeuo pipefail

INSTALL_DIR=/opt/devsecops-chain
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
SOURCE_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"
KEY_FILE=""
SSH_TEST=""

log() {
  printf '[void] %s\n' "$*"
}

die() {
  printf '[void] ERROR: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [[ -n "$KEY_FILE" && -f "$KEY_FILE" ]]; then
    rm -f -- "$KEY_FILE"
  fi
  if [[ -n "$SSH_TEST" && -f "$SSH_TEST" ]]; then
    rm -f -- "$SSH_TEST"
  fi
}
trap cleanup EXIT
trap 'printf "[void] ERROR: provisioning failed at line %s\n" "$LINENO" >&2' ERR

[[ "$EUID" -eq 0 ]] || die "run this script as root (for example: sudo env ... ./void/provision.sh)"
[[ -f "$SOURCE_DIR/continuous/watcher.py" ]] || die "Void source not found beside void/provision.sh"

# shellcheck disable=SC1091
. /etc/os-release
[[ "${ID:-}" == ubuntu && "${VERSION_ID:-}" == 24.04 ]] || \
  die "Void provisioning supports Ubuntu 24.04 LTS only"

VOID_DEV_USER=${VOID_DEV_USER:-voiddev}
VOID_DEV_SUDO=${VOID_DEV_SUDO:-0}
VOID_DEV_AUTHORIZED_KEYS=${VOID_DEV_AUTHORIZED_KEYS:-}
VOID_SSH_PORT=${VOID_SSH_PORT:-22}
VOID_WATCH_ROOT=${VOID_WATCH_ROOT:-/srv/void/projects}
VOID_WATCH_INTERVAL=${VOID_WATCH_INTERVAL:-120}
VOID_WATCH_POLICY=${VOID_WATCH_POLICY:-/srv/void/policy.json}
VOID_WATCH_NOTIFY=${VOID_WATCH_NOTIFY:-console}
VOID_WATCH_MAX_FILES=${VOID_WATCH_MAX_FILES:-100000}
VOID_WATCH_ONLINE=${VOID_WATCH_ONLINE:-0}
VOID_WATCH_SYMBOL_LEVEL=${VOID_WATCH_SYMBOL_LEVEL:-0}
VOID_WATCH_TRIVY_BIN=${VOID_WATCH_TRIVY_BIN:-/usr/bin/trivy}
VOID_TRIVY_DB_REPOSITORY=${VOID_TRIVY_DB_REPOSITORY:-ghcr.io/aquasecurity/trivy-db:2}
VOID_PREDOWNLOAD_DB=${VOID_PREDOWNLOAD_DB:-1}
VOID_RUN_TESTS=${VOID_RUN_TESTS:-1}

[[ "$VOID_DEV_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "invalid developer username"
[[ ${#VOID_DEV_USER} -le 32 ]] || die "developer username is too long"
for name in VOID_DEV_SUDO VOID_WATCH_ONLINE VOID_WATCH_SYMBOL_LEVEL \
  VOID_PREDOWNLOAD_DB VOID_RUN_TESTS; do
  [[ "${!name}" == 0 || "${!name}" == 1 ]] || die "$name must be 0 or 1"
done
for name in VOID_WATCH_ROOT VOID_WATCH_INTERVAL VOID_WATCH_POLICY \
  VOID_WATCH_NOTIFY VOID_WATCH_MAX_FILES VOID_WATCH_TRIVY_BIN \
  VOID_TRIVY_DB_REPOSITORY VOID_DEV_AUTHORIZED_KEYS VOID_SSH_PORT; do
  value=${!name}
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || die "$name must be one line"
done
[[ "$VOID_WATCH_ROOT" == /* ]] || die "VOID_WATCH_ROOT must be absolute"
[[ ! -L "$VOID_WATCH_ROOT" ]] || die "VOID_WATCH_ROOT must not be a symlink"
VOID_WATCH_ROOT="$(realpath -m -- "$VOID_WATCH_ROOT")"
[[ -z "$VOID_WATCH_POLICY" || "$VOID_WATCH_POLICY" == /* ]] || \
  die "VOID_WATCH_POLICY must be empty or absolute"
[[ "$VOID_WATCH_TRIVY_BIN" == /* ]] || die "VOID_WATCH_TRIVY_BIN must be absolute"
[[ "$VOID_WATCH_MAX_FILES" =~ ^[0-9]+$ && "$VOID_WATCH_MAX_FILES" -ge 1 ]] || \
  die "VOID_WATCH_MAX_FILES must be a positive integer"
case "$VOID_WATCH_NOTIFY" in
  console|auto|none) ;;
  *) die "VOID_WATCH_NOTIFY must be console, auto, or none" ;;
esac
[[ -n "$VOID_TRIVY_DB_REPOSITORY" ]] || die "VOID_TRIVY_DB_REPOSITORY cannot be empty"
[[ "$VOID_SSH_PORT" =~ ^[0-9]+$ ]] || die "VOID_SSH_PORT must be a TCP port"
(( 10#$VOID_SSH_PORT >= 1 && 10#$VOID_SSH_PORT <= 65535 )) || \
  die "VOID_SSH_PORT must be between 1 and 65535"
VOID_SSH_PORT=$((10#$VOID_SSH_PORT))

log "Installing base packages"
export DEBIAN_FRONTEND=noninteractive
APT_OPTIONS=(-o Acquire::Retries=3 -o Dpkg::Use-Pty=0)
apt-get "${APT_OPTIONS[@]}" update
apt-get "${APT_OPTIONS[@]}" install -y \
  ca-certificates curl gnupg wget apt-transport-https \
  python3 python3-venv python3-pip \
  git jq less rsync sqlite3 unzip build-essential acl \
  openssh-server ufw unattended-upgrades libnotify-bin

log "Installing Trivy from its signed apt repository"
KEY_FILE="$(mktemp)"
curl --fail --silent --show-error --location --retry 3 \
  https://aquasecurity.github.io/trivy-repo/deb/public.key \
  --output "$KEY_FILE"
gpg --batch --yes --dearmor --output /usr/share/keyrings/trivy.gpg "$KEY_FILE"
chmod 0644 /usr/share/keyrings/trivy.gpg
printf '%s\n' \
  'deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main' \
  > /etc/apt/sources.list.d/trivy.list
apt-get "${APT_OPTIONS[@]}" update
apt-get "${APT_OPTIONS[@]}" install -y trivy
[[ -x /usr/bin/trivy ]] || die "Trivy installation did not provide /usr/bin/trivy"

log "Creating the developer and scanner accounts"
if id "$VOID_DEV_USER" >/dev/null 2>&1; then
  DEV_UID="$(id -u "$VOID_DEV_USER")"
  [[ "$DEV_UID" -ge 1000 ]] || die "developer account must not be a system account"
  DEV_HOME="$(getent passwd "$VOID_DEV_USER" | cut -d: -f6)"
  [[ "$DEV_HOME" == /* && -d "$DEV_HOME" ]] || die "developer home is invalid"
  [[ ! -L "$DEV_HOME" ]] || die "developer home must not be a symlink"
  log "Using existing developer account: $VOID_DEV_USER"
else
  [[ -n "$VOID_DEV_AUTHORIZED_KEYS" ]] || \
    die "set VOID_DEV_AUTHORIZED_KEYS to an authorized_keys file when creating $VOID_DEV_USER"
  [[ -f "$VOID_DEV_AUTHORIZED_KEYS" && -s "$VOID_DEV_AUTHORIZED_KEYS" ]] || \
    die "VOID_DEV_AUTHORIZED_KEYS must name a non-empty file"
  useradd --create-home --user-group --home-dir "/home/$VOID_DEV_USER" \
    --shell /bin/bash "$VOID_DEV_USER"
  passwd --lock "$VOID_DEV_USER" >/dev/null
  DEV_HOME="/home/$VOID_DEV_USER"
  log "Created developer account: $VOID_DEV_USER"
fi

DEV_GROUP="$(id -gn "$VOID_DEV_USER")"
[[ "$VOID_WATCH_ROOT" == /srv/void || "$VOID_WATCH_ROOT" == /srv/void/* ]] || \
  die "VOID_WATCH_ROOT must be /srv/void or a path beneath it"
[[ ! -L /srv/void ]] || die "/srv/void must not be a symlink"

install -d -m 0700 -o "$VOID_DEV_USER" -g "$DEV_GROUP" "$DEV_HOME"
[[ ! -L "$DEV_HOME/.ssh" ]] || die "developer .ssh must not be a symlink"
install -d -m 0700 -o "$VOID_DEV_USER" -g "$DEV_GROUP" "$DEV_HOME/.ssh"
[[ ! -L "$DEV_HOME/.ssh/authorized_keys" ]] || \
  die "developer authorized_keys must not be a symlink"
if [[ -n "$VOID_DEV_AUTHORIZED_KEYS" ]]; then
  [[ -f "$VOID_DEV_AUTHORIZED_KEYS" && -s "$VOID_DEV_AUTHORIZED_KEYS" ]] || \
    die "VOID_DEV_AUTHORIZED_KEYS must name a non-empty file"
  if [[ ! -s "$DEV_HOME/.ssh/authorized_keys" ]]; then
    install -m 0600 -o "$VOID_DEV_USER" -g "$DEV_GROUP" \
      "$VOID_DEV_AUTHORIZED_KEYS" "$DEV_HOME/.ssh/authorized_keys"
  else
    log "Keeping existing SSH authorized_keys"
  fi
fi
if [[ -f "$DEV_HOME/.ssh/authorized_keys" ]]; then
  chmod 0600 "$DEV_HOME/.ssh/authorized_keys"
  chown "$VOID_DEV_USER:$DEV_GROUP" "$DEV_HOME/.ssh/authorized_keys"
fi
if [[ "$VOID_DEV_USER" == vagrant ]]; then
  passwd --lock vagrant >/dev/null
fi

for group in adm systemd-journal; do
  if getent group "$group" >/dev/null; then
    usermod --append --groups "$group" "$VOID_DEV_USER"
  fi
done

if [[ "$VOID_DEV_SUDO" == 1 ]]; then
  usermod --append --groups sudo "$VOID_DEV_USER"
  SUDOERS_TMP="$(mktemp)"
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$VOID_DEV_USER" > "$SUDOERS_TMP"
  visudo --check --file "$SUDOERS_TMP"
  install -m 0440 "$SUDOERS_TMP" "/etc/sudoers.d/90-void-${VOID_DEV_USER}"
  rm -f -- "$SUDOERS_TMP"
else
  SUDOERS_TMP="$(mktemp)"
  printf '%s ALL=(root) NOPASSWD: /usr/bin/systemctl start void-watcher.service, /usr/bin/systemctl stop void-watcher.service, /usr/bin/systemctl restart void-watcher.service\n' \
    "$VOID_DEV_USER" > "$SUDOERS_TMP"
  visudo --check --file "$SUDOERS_TMP"
  install -m 0440 "$SUDOERS_TMP" "/etc/sudoers.d/91-void-watcher-${VOID_DEV_USER}"
  rm -f -- "$SUDOERS_TMP"
fi

if ! getent group voidwatch >/dev/null; then
  groupadd --system voidwatch
fi
if ! id voidwatch >/dev/null 2>&1; then
  useradd --system --gid voidwatch --home-dir /nonexistent \
    --shell /usr/sbin/nologin voidwatch
fi

install -d -m 0750 -o "$VOID_DEV_USER" -g "$DEV_GROUP" /srv/void
install -d -m 0750 -o "$VOID_DEV_USER" -g "$DEV_GROUP" "$VOID_WATCH_ROOT"
setfacl -R -P -m u:voidwatch:rX /srv/void
find /srv/void -type d -exec setfacl -m d:u:voidwatch:rX {} +

log "Installing Void under $INSTALL_DIR"
install -d -m 0755 "$INSTALL_DIR"
if [[ "$SOURCE_DIR" != "$INSTALL_DIR" ]]; then
  rsync -a --delete \
    --exclude='.git/' \
    --exclude='.vagrant/' \
    --exclude='.venv/' \
    --exclude='venv/' \
    --exclude='__pycache__/' \
    --exclude='.pytest_cache/' \
    --exclude='.devsecops-watch/' \
    --exclude='.env' \
    --exclude='.env.*' \
    --exclude='*.pyc' \
    --exclude='data/*.db' \
    --exclude='data/*-cache.json' \
    --exclude='output/' \
    "$SOURCE_DIR/" "$INSTALL_DIR/"
fi
chown -R root:root "$INSTALL_DIR"
find "$INSTALL_DIR" -type d -exec chmod 0755 {} +
find "$INSTALL_DIR" -type f -exec chmod 0644 {} +
chgrp -R "$DEV_GROUP" "$INSTALL_DIR/data"
chmod -R g+rwX "$INSTALL_DIR/data"

python3 -m venv "$INSTALL_DIR/.venv"
chown -R root:root "$INSTALL_DIR/.venv"
if [[ "$VOID_RUN_TESTS" == 1 ]]; then
  "$INSTALL_DIR/.venv/bin/python" -m unittest discover -s "$INSTALL_DIR/tests" \
    >/tmp/void-install-tests.log 2>&1 || {
      tail -n 80 /tmp/void-install-tests.log >&2
      die "offline test suite failed"
    }
  rm -f -- /tmp/void-install-tests.log
fi

if [[ -z "$VOID_WATCH_POLICY" ]]; then
  :
elif [[ "$VOID_WATCH_POLICY" == /srv/void/policy.json ]]; then
  install -d -m 0750 -o "$VOID_DEV_USER" -g "$DEV_GROUP" /srv/void
  [[ ! -L "$VOID_WATCH_POLICY" ]] || die "policy file must not be a symlink"
  if [[ ! -e "$VOID_WATCH_POLICY" ]]; then
    install -m 0640 -o "$VOID_DEV_USER" -g "$DEV_GROUP" \
      "$INSTALL_DIR/.security/policy.json" "$VOID_WATCH_POLICY"
  fi
  setfacl -m u:voidwatch:r-- "$VOID_WATCH_POLICY"
elif [[ ! -f "$VOID_WATCH_POLICY" ]]; then
  die "policy file not found: $VOID_WATCH_POLICY"
fi

install -d -m 0750 -o voidwatch -g voidwatch /var/cache/void-watcher
install -d -m 0750 -o voidwatch -g voidwatch /var/cache/void-watcher/trivy
install -d -m 0750 -o voidwatch -g "$DEV_GROUP" /var/lib/void-watcher

if [[ "$VOID_PREDOWNLOAD_DB" == 1 ]]; then
  log "Downloading the initial Trivy vulnerability database"
  runuser -u voidwatch -g voidwatch -- env \
    TRIVY_CACHE_DIR=/var/cache/void-watcher/trivy \
    TRIVY_DB_REPOSITORY="$VOID_TRIVY_DB_REPOSITORY" \
    /usr/bin/trivy image --download-db-only --timeout 20m
fi

log "Validating watch configuration"
"$INSTALL_DIR/.venv/bin/python" -c \
  'import math, sys; value = float(sys.argv[1]); assert math.isfinite(value) and value >= 1' \
  "$VOID_WATCH_INTERVAL" || die "VOID_WATCH_INTERVAL must be at least 1 second"
runuser -u voidwatch -g "$DEV_GROUP" -- test -r "$VOID_WATCH_ROOT" || \
  die "scanner account cannot read the watch root"
if [[ -n "$VOID_WATCH_POLICY" ]]; then
  runuser -u voidwatch -g "$DEV_GROUP" -- test -r "$VOID_WATCH_POLICY" || \
    die "scanner account cannot read the policy file"
fi
runuser -u voidwatch -g "$DEV_GROUP" -- /bin/sh -c \
  'cd /opt/devsecops-chain && .venv/bin/python -c "import continuous.watcher"'

log "Hardening SSH and the host firewall"
install -d -m 0755 /etc/ssh/sshd.d
SSH_DROPIN=/etc/ssh/sshd.d/00-void.conf
SSH_TEST="$(mktemp)"
cat /etc/ssh/sshd_config > "$SSH_TEST"
cat >> "$SSH_TEST" <<EOF

PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers $VOID_DEV_USER
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
UseDNS no
EOF
/usr/sbin/sshd -t -f "$SSH_TEST"
cat > "$SSH_DROPIN" <<EOF
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
PermitRootLogin no
PubkeyAuthentication yes
AuthenticationMethods publickey
AuthorizedKeysFile .ssh/authorized_keys
AllowUsers $VOID_DEV_USER
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowAgentForwarding no
PermitTunnel no
ClientAliveInterval 300
ClientAliveCountMax 2
UseDNS no
EOF
/usr/sbin/sshd -t
systemctl reload ssh

ufw default deny incoming
ufw default allow outgoing
ufw limit OpenSSH
if [[ "$VOID_SSH_PORT" != 22 ]]; then
  ufw limit "$VOID_SSH_PORT/tcp"
fi
ufw --force enable

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-PackageLists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer

log "Installing boot-time services"
install -m 0644 "$SCRIPT_DIR/void-watcher.service" /etc/systemd/system/void-watcher.service
install -m 0644 "$SCRIPT_DIR/void-trivy-db.service" /etc/systemd/system/void-trivy-db.service
install -m 0644 "$SCRIPT_DIR/void-trivy-db.timer" /etc/systemd/system/void-trivy-db.timer
install -m 0755 "$SCRIPT_DIR/void-watcher" /usr/local/bin/void-watcher
install -m 0755 "$SCRIPT_DIR/voidctl" /usr/local/bin/voidctl

install -d -m 0755 /etc/systemd/system/void-watcher.service.d
printf '[Service]\nGroup=%s\nSupplementaryGroups=voidwatch\n' "$DEV_GROUP" \
  > /etc/systemd/system/void-watcher.service.d/10-access.conf

cat > /etc/void-watcher.env <<EOF
VOID_WATCH_ROOT=$VOID_WATCH_ROOT
VOID_WATCH_INTERVAL=$VOID_WATCH_INTERVAL
VOID_WATCH_POLICY=$VOID_WATCH_POLICY
VOID_WATCH_NOTIFY=$VOID_WATCH_NOTIFY
VOID_WATCH_MAX_FILES=$VOID_WATCH_MAX_FILES
VOID_WATCH_ONLINE=$VOID_WATCH_ONLINE
VOID_WATCH_SYMBOL_LEVEL=$VOID_WATCH_SYMBOL_LEVEL
VOID_WATCH_TRIVY_BIN=$VOID_WATCH_TRIVY_BIN
TRIVY_CACHE_DIR=/var/cache/void-watcher/trivy
TRIVY_DB_REPOSITORY=$VOID_TRIVY_DB_REPOSITORY
EOF
chmod 0644 /etc/void-watcher.env

systemctl daemon-reload
systemd-analyze verify \
  /etc/systemd/system/void-watcher.service \
  /etc/systemd/system/void-trivy-db.service \
  /etc/systemd/system/void-trivy-db.timer
systemctl enable void-watcher.service void-trivy-db.timer
systemctl start void-watcher.service
systemctl enable --now void-trivy-db.timer
systemctl is-active --quiet void-watcher.service || {
  journalctl -u void-watcher.service -n 80 --no-pager >&2 || true
  die "void-watcher did not start"
}

log "Void is ready"
printf '%s\n' \
  "  Developer:    $VOID_DEV_USER" \
  "  Watch root:   $VOID_WATCH_ROOT" \
  "  Cadence:      ${VOID_WATCH_INTERVAL}s" \
  "  Service:      void-watcher.service (enabled at boot)" \
  "  DB refresh:   void-trivy-db.timer (daily)" \
  "  Check status: voidctl status" \
  "  Live alerts:  voidctl logs"
