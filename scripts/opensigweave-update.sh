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

if [[ ! -e "$REQ_FILE" || -L "$REQ_FILE" ]]; then
    echo "No regular update request found at $REQ_FILE"
    exit 0
fi

PY_BIN="${APP_DIR}/venv/bin/python"
if [[ ! -x "$PY_BIN" ]]; then
    PY_BIN="python3"
fi

write_json_safe() {
    local target_file="$1"
    local app_user="$2"
    local json_payload="$3"
    "$PY_BIN" - "$target_file" "$app_user" "$json_payload" <<'PY'
import json, os, pwd, secrets, sys

target_file, app_user, raw_json = sys.argv[1:4]
parent_dir = os.path.dirname(os.path.abspath(target_file))
base_name = os.path.basename(target_file)
payload = json.loads(raw_json)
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
        if os.geteuid() == 0:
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
}

write_capabilities() {
    local json_payload
    json_payload="$("$PY_BIN" - "$AUTO_UPDATE_RSPAMD_LUA" <<'PY'
import json, sys
from datetime import datetime, timezone
auto_lua = sys.argv[1]
print(json.dumps({
    "updater_installed": True,
    "auto_lua_enabled": auto_lua.strip().lower() in {"1", "true", "yes", "on"},
    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}))
PY
)"
    write_json_safe "$CAP_FILE" "$APP_USER" "$json_payload"
}

write_status() {
    local state="$1"
    local message="$2"
    local channel="${3:-}"
    local target_ref="${4:-}"
    local lua_changed="${5:-false}"
    local lua_updated="${6:-false}"
    local json_payload
    json_payload="$("$PY_BIN" - "$state" "$message" "$channel" "$target_ref" "$lua_changed" "$lua_updated" <<'PY'
import json, sys
from datetime import datetime, timezone
state, msg, chan, ref, lua_chg, lua_upd = sys.argv[1:7]
print(json.dumps({
    "state": state,
    "message": msg,
    "channel": chan,
    "target_ref": ref,
    "lua_changed": lua_chg == "true",
    "lua_updated": lua_upd == "true",
    "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}))
PY
)"
    write_json_safe "$STATUS_FILE" "$APP_USER" "$json_payload"
}

ensure_safe_app_dirs() {
    "$PY_BIN" - "$APP_USER" "$BRANDING_DIR" "$DATA_DIR" "${DATA_DIR}/assets" "${DATA_DIR}/backups" <<'PY'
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
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        os.fchmod(fd, 0o750)
    finally:
        os.close(fd)
PY
}

backup_lua_safely() {
    local src_lua="$1"
    local backups_dir="$2"
    local app_user="$3"
    "$PY_BIN" - "$src_lua" "$backups_dir" "$app_user" <<'PY'
import os, pwd, secrets, stat, sys
from datetime import datetime, timezone

src_lua, backups_dir, app_user = sys.argv[1:4]
gid = 0
try:
    gid = pwd.getpwnam(app_user).pw_gid
except KeyError:
    pass

src_fd = os.open(src_lua, os.O_RDONLY | os.O_NOFOLLOW)
try:
    st = os.fstat(src_fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 5 * 1024 * 1024:
        raise RuntimeError("Invalid source Lua file for backup")
    chunks = []
    while True:
        chunk = os.read(src_fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    content = b"".join(chunks)
finally:
    os.close(src_fd)

dir_fd = os.open(os.path.abspath(backups_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    bak_name = f"opensigweave.lua.bak.{stamp}.{secrets.token_hex(4)}"
    dst_fd = os.open(bak_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dir_fd)
    try:
        view = memoryview(content)
        while view:
            written = os.write(dst_fd, view)
            view = view[written:]
        os.fsync(dst_fd)
        os.fchmod(dst_fd, 0o644)
        if os.geteuid() == 0:
            os.fchown(dst_fd, 0, gid)
    finally:
        os.close(dst_fd)
finally:
    os.close(dir_fd)
PY
}

PARSED="$("$PY_BIN" - "$DATA_DIR" <<'PY'
import json, os, re, stat, sys

data_dir = os.path.abspath(sys.argv[1])
dir_fd = os.open(data_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    try:
        fd = os.open("update-request.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except FileNotFoundError:
        sys.exit(2)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > 65536:
            sys.exit(1)
        raw_bytes = os.read(fd, 65537)
        if len(raw_bytes) > 65536:
            sys.exit(1)
    finally:
        os.close(fd)
        try:
            os.unlink("update-request.json", dir_fd=dir_fd)
        except OSError:
            pass
    data = json.loads(raw_bytes.decode("utf-8"))
finally:
    os.close(dir_fd)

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
    status_rc=$?
    if [[ "$status_rc" -eq 2 ]]; then
        echo "No update request found at $REQ_FILE"
        exit 0
    fi
    write_status "failed" "Rejected malformed or unsafe update request payload." "" "" "false" "false"
    exit 1
}

CHANNEL="${PARSED%%$'\t'*}"
TARGET_REF="${PARSED#*$'\t'}"

write_status "running" "Applying OpenSigWeave update (${TARGET_REF})..." "$CHANNEL" "$TARGET_REF" "false" "false"

git_app() {
    git -c safe.directory="${APP_DIR}" -C "${APP_DIR}" "$@"
}

PREV_COMMIT="$(git_app rev-parse HEAD)"
PREV_BRANCH="$(git_app symbolic-ref --short -q HEAD || true)"
PREV_REQ_HASH="$(sha256sum "${APP_DIR}/requirements.txt" | awk '{print $1}')"
NEW_REQ_HASH="$PREV_REQ_HASH"
PIP_MODIFIED="false"
PREV_LUA_HASH=""
if [[ -f "${APP_DIR}/rspamd/opensigweave.lua" ]]; then
    PREV_LUA_HASH="$(sha256sum "${APP_DIR}/rspamd/opensigweave.lua" | awk '{print $1}')"
fi

rollback_and_fail() {
    local reason="$1"
    if [[ -n "$PREV_BRANCH" ]]; then
        git_app checkout -B "$PREV_BRANCH" "$PREV_COMMIT" || git_app checkout -f "$PREV_COMMIT" || true
    else
        git_app checkout -f "$PREV_COMMIT" || true
    fi
    if [[ ("$PIP_MODIFIED" == "true" || "$NEW_REQ_HASH" != "$PREV_REQ_HASH") && -x "${APP_DIR}/venv/bin/pip" ]]; then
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
    PIP_MODIFIED="true"
    "${APP_DIR}/venv/bin/pip" install --no-cache-dir -r "${APP_DIR}/requirements.txt" || rollback_and_fail "pip install failed"
fi

ensure_safe_app_dirs || rollback_and_fail "directory permission check failed"
if [[ -f "${APP_DIR}/.env" && ! -L "${APP_DIR}/.env" ]]; then
    chown -h "root:${APP_USER}" "${APP_DIR}/.env"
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
            if [[ -f "$DEST_LUA" && ! -L "$DEST_LUA" ]]; then
                backup_lua_safely "$DEST_LUA" "${DATA_DIR}/backups" "$APP_USER"
            fi
            cp "${APP_DIR}/rspamd/opensigweave.lua" "$DEST_LUA"
            chown -h messagebus:syslog "$DEST_LUA" 2>/dev/null || true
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
