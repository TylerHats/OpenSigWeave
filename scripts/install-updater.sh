#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "Please run as root (e.g. sudo bash scripts/install-updater.sh)"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

APP_DIR="${APP_DIR:-$REPO_DIR}"
DATA_DIR="${DATA_DIR:-/var/lib/opensigweave}"
BRANDING_DIR="${BRANDING_DIR:-${APP_DIR}/branding}"
SERVICE_NAME="${SERVICE_NAME:-opensigweave}"
APP_USER="${APP_USER:-opensigweave}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:8085/healthz}"
AUTO_UPDATE_RSPAMD_LUA="${AUTO_UPDATE_RSPAMD_LUA:-false}"
MAILCOW_DIR="${MAILCOW_DIR:-/opt/mailcow-dockerized}"

CONF_FILE="/etc/opensigweave-updater.conf"
if [[ ! -f "$CONF_FILE" ]]; then
    cat >"$CONF_FILE" <<EOF
# Configuration for /usr/local/sbin/opensigweave-update.sh
APP_DIR="${APP_DIR}"
DATA_DIR="${DATA_DIR}"
BRANDING_DIR="${BRANDING_DIR}"
SERVICE_NAME="${SERVICE_NAME}"
APP_USER="${APP_USER}"
HEALTH_URL="${HEALTH_URL}"
# Set to "true" to automatically copy updated rspamd/opensigweave.lua into Mailcow and restart rspamd-mailcow:
AUTO_UPDATE_RSPAMD_LUA="${AUTO_UPDATE_RSPAMD_LUA}"
MAILCOW_DIR="${MAILCOW_DIR}"
EOF
    chmod 644 "$CONF_FILE"
fi

# Source effective config so paths below match administrator overrides.
# shellcheck disable=SC1090
source "$CONF_FILE"

install -m 755 -o root -g root "${SCRIPT_DIR}/opensigweave-update.sh" /usr/local/sbin/opensigweave-update.sh

sed "s|/var/lib/opensigweave/update-request.json|${DATA_DIR}/update-request.json|g" \
    "${SCRIPT_DIR}/opensigweave-updater.path" >/etc/systemd/system/opensigweave-updater.path
install -m 644 -o root -g root "${SCRIPT_DIR}/opensigweave-updater.service" /etc/systemd/system/opensigweave-updater.service

PY_BIN="${APP_DIR}/venv/bin/python"
if [[ ! -x "$PY_BIN" ]]; then
    PY_BIN="python3"
fi

"$PY_BIN" - "$APP_USER" "${DATA_DIR}" "${DATA_DIR}/assets" "${DATA_DIR}/backups" "${BRANDING_DIR}" <<'PY'
import os, pwd, stat, sys

app_user = sys.argv[1]
dirs = sys.argv[2:]
try:
    pw = pwd.getpwnam(app_user)
    uid, gid = pw.pw_uid, pw.pw_gid
except KeyError:
    uid, gid = 0, 0

for path in dirs:
    abs_path = os.path.abspath(path)
    if os.path.islink(abs_path):
        raise RuntimeError(f"Refusing symlink directory path: {abs_path}")
    os.makedirs(abs_path, mode=0o750, exist_ok=True)
    fd = os.open(abs_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"Expected directory at {abs_path}")
        os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o750)
    finally:
        os.close(fd)
PY

# Ensure hardened main service sandbox grants R/W access to DATA_DIR and BRANDING_DIR
DROPIN_DIR="/etc/systemd/system/${SERVICE_NAME}.service.d"
mkdir -p "${DROPIN_DIR}"
cat >"${DROPIN_DIR}/10-branding-rw.conf" <<EOF
[Service]
ReadWritePaths=${DATA_DIR} ${BRANDING_DIR}
Environment="PATH=${APP_DIR}/venv/bin:/usr/local/bin:/usr/bin:/bin"
EOF
chmod 644 "${DROPIN_DIR}/10-branding-rw.conf"

"$PY_BIN" - "${DATA_DIR}/updater-capabilities.json" "${AUTO_UPDATE_RSPAMD_LUA}" "${APP_USER}" <<'PY'
import json, os, pwd, secrets, sys
from datetime import datetime, timezone

cap_file, auto_lua, app_user = sys.argv[1:4]
parent_dir = os.path.dirname(os.path.abspath(cap_file))
base_name = os.path.basename(cap_file)
payload = {
    "updater_installed": True,
    "auto_lua_enabled": auto_lua.strip().lower() in {"1", "true", "yes", "on"},
    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
encoded = json.dumps(payload, indent=2).encode("utf-8")

gid = 0
try:
    gid = pwd.getpwnam(app_user).pw_gid
except KeyError:
    pass

dir_fd = os.open(parent_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
tmp_name = f".{base_name}.{secrets.token_hex(16)}.tmp"
created = False
try:
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dir_fd)
    created = True
    try:
        view = memoryview(encoded)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.fchmod(fd, 0o644)
        os.fchown(fd, 0, gid)
    finally:
        os.close(fd)
    os.replace(tmp_name, base_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    created = False
finally:
    if created:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
    os.close(dir_fd)
PY

systemctl daemon-reload
systemctl enable --now opensigweave-updater.path
if systemctl is-active --quiet "${SERVICE_NAME}"; then
    systemctl restart "${SERVICE_NAME}"
fi

echo "OpenSigWeave systemd updater installed cleanly."
echo " - Config: $CONF_FILE"
echo " - Drop-in: ${DROPIN_DIR}/10-branding-rw.conf"
echo " - Watcher: opensigweave-updater.path"
echo " - Branding R/W dir: $BRANDING_DIR"
