#!/usr/bin/env bash
set -euo pipefail

CONF_FILE="/etc/opensigweave-updater.conf"

APP_DIR="/etc/OpenSigWeave"
DATA_DIR="/var/lib/opensigweave"
BRANDING_DIR="/etc/OpenSigWeave/branding"
SERVICE_NAME="opensigweave"
APP_USER="opensigweave"
HEALTH_URL="http://127.0.0.1:8085/healthz"
AUTO_UPDATE_RSPAMD_LUA="false"
MAILCOW_DIR="/opt/mailcow-dockerized"

if [[ -f "$CONF_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$CONF_FILE"
fi

REQ_FILE="${DATA_DIR}/update-request.json"
STATUS_FILE="${DATA_DIR}/update-status.json"
CAP_FILE="${DATA_DIR}/updater-capabilities.json"

if [[ ! -f "$REQ_FILE" ]]; then
    echo "No update request found at $REQ_FILE"
    exit 0
fi

PY_BIN="${APP_DIR}/venv/bin/python"
if [[ ! -x "$PY_BIN" ]]; then
    PY_BIN="python3"
fi

write_capabilities() {
    "$PY_BIN" - "$CAP_FILE" "$AUTO_UPDATE_RSPAMD_LUA" "$APP_USER" <<'PY'
import json, os, pwd, sys
from datetime import datetime, timezone
cap_file, auto_lua, app_user = sys.argv[1:4]
payload = {
    "updater_installed": True,
    "auto_lua_enabled": auto_lua.strip().lower() in {"1", "true", "yes", "on"},
    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
tmp = cap_file + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
os.chmod(tmp, 0o644)
try:
    pw = pwd.getpwnam(app_user)
    os.chown(tmp, pw.pw_uid, pw.pw_gid)
except KeyError:
    pass
os.replace(tmp, cap_file)
PY
}

write_status() {
    local state="$1"
    local message="$2"
    local channel="${3:-}"
    local target_ref="${4:-}"
    local lua_changed="${5:-false}"
    local lua_updated="${6:-false}"
    "$PY_BIN" - "$STATUS_FILE" "$APP_USER" "$state" "$message" "$channel" "$target_ref" "$lua_changed" "$lua_updated" <<'PY'
import json, os, pwd, sys
from datetime import datetime, timezone
status_file, app_user, state, msg, chan, ref, lua_chg, lua_upd = sys.argv[1:9]
payload = {
    "state": state,
    "message": msg,
    "channel": chan,
    "target_ref": ref,
    "lua_changed": lua_chg == "true",
    "lua_updated": lua_upd == "true",
    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
tmp = status_file + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
os.chmod(tmp, 0o644)
try:
    pw = pwd.getpwnam(app_user)
    os.chown(tmp, pw.pw_uid, pw.pw_gid)
except KeyError:
    pass
os.replace(tmp, status_file)
PY
}

PARSED="$("$PY_BIN" - "$REQ_FILE" <<'PY'
import json, re, sys
req_file = sys.argv[1]
with open(req_file, "r", encoding="utf-8") as f:
    data = json.load(f)
channel = str(data.get("channel", "")).strip()
ref = str(data.get("target_ref", "")).strip()
if channel == "stable" and re.match(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?$", ref):
    print(f"{channel}\t{ref}")
elif channel == "alpha" and re.match(r"^[0-9a-f]{40}$", ref.lower()):
    print(f"{channel}\t{ref.lower()}")
else:
    sys.exit(1)
PY
)" || {
    rm -f "$REQ_FILE"
    write_status "failed" "Rejected malformed update request payload." "" "" "false" "false"
    exit 1
}

rm -f "$REQ_FILE"
CHANNEL="${PARSED%%$'\t'*}"
TARGET_REF="${PARSED#*$'\t'}"

write_status "running" "Applying OpenSigWeave update (${TARGET_REF})..." "$CHANNEL" "$TARGET_REF" "false" "false"

git_app() {
    git -c safe.directory="${APP_DIR}" -C "${APP_DIR}" "$@"
}

PREV_COMMIT="$(git_app rev-parse HEAD)"
PREV_REQ_HASH="$(sha256sum "${APP_DIR}/requirements.txt" | awk '{print $1}')"
PREV_LUA_HASH=""
if [[ -f "${APP_DIR}/rspamd/opensigweave.lua" ]]; then
    PREV_LUA_HASH="$(sha256sum "${APP_DIR}/rspamd/opensigweave.lua" | awk '{print $1}')"
fi

rollback_and_fail() {
    local reason="$1"
    git_app checkout -f "$PREV_COMMIT" || true
    local curr_req_hash
    curr_req_hash="$(sha256sum "${APP_DIR}/requirements.txt" | awk '{print $1}')"
    if [[ "$curr_req_hash" != "$PREV_REQ_HASH" && -x "${APP_DIR}/venv/bin/pip" ]]; then
        "${APP_DIR}/venv/bin/pip" install --no-cache-dir -r "${APP_DIR}/requirements.txt" || true
    fi
    systemctl restart "$SERVICE_NAME" || true
    write_status "rolled_back" "Update to ${TARGET_REF} failed (${reason}) and rolled back to ${PREV_COMMIT:0:7}." "$CHANNEL" "$TARGET_REF" "false" "false"
    write_capabilities
    exit 1
}

git_app fetch --tags origin || rollback_and_fail "git fetch failed"

if [[ "$CHANNEL" == "alpha" ]]; then
    git_app merge-base --is-ancestor "$TARGET_REF" origin/main || rollback_and_fail "target commit not on origin/main"
    git_app checkout -B main "$TARGET_REF" || rollback_and_fail "git checkout failed"
else
    git_app rev-parse -q --verify "refs/tags/${TARGET_REF}" >/dev/null || rollback_and_fail "release tag not found"
    git_app checkout --detach "$TARGET_REF" || rollback_and_fail "git tag checkout failed"
fi

NEW_REQ_HASH="$(sha256sum "${APP_DIR}/requirements.txt" | awk '{print $1}')"
if [[ "$NEW_REQ_HASH" != "$PREV_REQ_HASH" && -x "${APP_DIR}/venv/bin/pip" ]]; then
    "${APP_DIR}/venv/bin/pip" install --no-cache-dir -r "${APP_DIR}/requirements.txt" || rollback_and_fail "pip install failed"
fi

mkdir -p "$BRANDING_DIR" "${DATA_DIR}/assets" "${DATA_DIR}/backups"
chown -R "${APP_USER}:${APP_USER}" "$BRANDING_DIR" "$DATA_DIR"
chmod 750 "$BRANDING_DIR" "${DATA_DIR}"
if [[ -f "${APP_DIR}/.env" ]]; then
    chown "root:${APP_USER}" "${APP_DIR}/.env"
    chmod 640 "${APP_DIR}/.env"
fi
if [[ -f "${APP_DIR}/scripts/opensigweave-update.sh" ]]; then
    install -m 755 -o root -g root "${APP_DIR}/scripts/opensigweave-update.sh" /usr/local/sbin/opensigweave-update.sh
fi

DROPIN_DIR="/etc/systemd/system/${SERVICE_NAME}.service.d"
mkdir -p "${DROPIN_DIR}"
cat >"${DROPIN_DIR}/10-branding-rw.conf" <<EOF
[Service]
ReadWritePaths=${DATA_DIR} ${BRANDING_DIR}
Environment="PATH=${APP_DIR}/venv/bin:/usr/local/bin:/usr/bin:/bin"
EOF
chmod 644 "${DROPIN_DIR}/10-branding-rw.conf"
systemctl daemon-reload

systemctl restart "$SERVICE_NAME" || rollback_and_fail "systemctl restart failed"

HEALTH_OK="false"
for _ in $(seq 1 30); do
    if "$PY_BIN" - "$HEALTH_URL" <<'PY' >/dev/null 2>&1; then
import sys, urllib.request
with urllib.request.urlopen(sys.argv[1], timeout=2) as r:
    sys.exit(0 if r.status == 200 else 1)
PY
        HEALTH_OK="true"
        break
    fi
    sleep 1
done

if [[ "$HEALTH_OK" != "true" ]]; then
    rollback_and_fail "healthcheck failed after restart"
fi

NEW_LUA_HASH=""
if [[ -f "${APP_DIR}/rspamd/opensigweave.lua" ]]; then
    NEW_LUA_HASH="$(sha256sum "${APP_DIR}/rspamd/opensigweave.lua" | awk '{print $1}')"
fi

LUA_CHANGED="false"
LUA_UPDATED="false"
if [[ -n "$NEW_LUA_HASH" && "$NEW_LUA_HASH" != "$PREV_LUA_HASH" ]]; then
    LUA_CHANGED="true"
    if [[ "${AUTO_UPDATE_RSPAMD_LUA,,}" =~ ^(1|true|yes|on)$ ]]; then
        DEST_LUA="${MAILCOW_DIR}/data/conf/rspamd/plugins.d/opensigweave.lua"
        if [[ -d "$(dirname "$DEST_LUA")" ]]; then
            if [[ -f "$DEST_LUA" ]]; then
                cp -a "$DEST_LUA" "${DATA_DIR}/backups/opensigweave.lua.bak.$(date -u +%Y%m%d%H%M%S)"
            fi
            cp "${APP_DIR}/rspamd/opensigweave.lua" "$DEST_LUA"
            chown messagebus:syslog "$DEST_LUA" 2>/dev/null || true
            chmod 644 "$DEST_LUA"
            if [[ -f "${MAILCOW_DIR}/docker-compose.yml" ]] && docker compose version >/dev/null 2>&1; then
                docker compose -f "${MAILCOW_DIR}/docker-compose.yml" restart rspamd-mailcow >/dev/null 2>&1 && LUA_UPDATED="true" || true
            elif docker ps --format '{{.Names}}' | grep -qx "mailcowdockerized-rspamd-mailcow-1"; then
                docker restart mailcowdockerized-rspamd-mailcow-1 >/dev/null 2>&1 && LUA_UPDATED="true" || true
            fi
        fi
    fi
fi

MSG="Updated cleanly to ${TARGET_REF}."
if [[ "$LUA_CHANGED" == "true" && "$LUA_UPDATED" == "true" ]]; then
    MSG="Updated to ${TARGET_REF} and automatically synced Mailcow opensigweave.lua."
elif [[ "$LUA_CHANGED" == "true" ]]; then
    MSG="Updated to ${TARGET_REF}. Note: rspamd/opensigweave.lua changed — please copy it to Mailcow."
fi

write_capabilities
write_status "succeeded" "$MSG" "$CHANNEL" "$TARGET_REF" "$LUA_CHANGED" "$LUA_UPDATED"
