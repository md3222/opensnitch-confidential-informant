#!/usr/bin/env bash
# Gatekeeper cutover: back up configs/rules, stop the stock OpenSnitch UI,
# install the Gatekeeper launcher/autostart and start Gatekeeper in the tray.
#
# NEVER: never stop/restart opensnitchd, never edit nftables/UFW, never touch
# active SSH/remote-access sessions or essential connectivity apps. Existing
# rules and daemon config are only read.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_NAME="$(basename "$0")"
ASSUME_YES=0
BACKUP_DIR=""
AUTOSTART_TMP=""

log() { printf '[cutover] %s\n' "$*"; }
die() { printf '[cutover] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Usage: $SCRIPT_NAME [--yes] [--backup-dir DIR]

  --yes             Skip the interactive confirmation prompt.
  --backup-dir DIR  Where to store the backup (default:
                    ~/gatekeeper-backup-YYYYmmdd-HHMMSS)

Before stopping the stock UI this script backs up:
  /etc/opensnitchd/default-config.json
  /etc/opensnitchd/system-fw.json
  /etc/opensnitchd/rules/
  ~/.config/opensnitch/settings.conf
  ~/.config/autostart/opensnitch_ui.desktop

It then stops only the stock UI process, disables its autostart entry, installs
Gatekeeper's user launcher/autostart, starts Gatekeeper in the background tray,
and verifies the socket permissions and that opensnitchd reconnects. It does
not modify opensnitchd configuration/rules or firewall state.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1; shift ;;
    --backup-dir) BACKUP_DIR="${2:?missing backup dir}"; shift 2 ;;
    --backup-dir=*) BACKUP_DIR="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ ! -x /usr/bin/opensnitch-ui ]]; then
  die "Rollback target /usr/bin/opensnitch-ui is missing or not executable; refusing to cut over."
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
if [[ -z "$BACKUP_DIR" ]]; then
  BACKUP_DIR="${HOME}/gatekeeper-backup-${STAMP}"
fi
if [[ -L "$BACKUP_DIR" ]]; then
  die "--backup-dir must not be a symlink: ${BACKUP_DIR}"
elif [[ -e "$BACKUP_DIR" ]]; then
  if [[ ! -d "$BACKUP_DIR" || -n "$(ls -A "$BACKUP_DIR" 2>/dev/null || true)" ]]; then
    die "--backup-dir must be a new or empty directory: ${BACKUP_DIR}"
  fi
else
  mkdir -p "$BACKUP_DIR"
fi
chmod 0700 "$BACKUP_DIR"
MANIFEST="${BACKUP_DIR}/SHA256SUMS"
: > "$MANIFEST"
LOG_DIR="${HOME}/.cache/gatekeeper"
mkdir -p "$LOG_DIR"
chmod 0700 "$LOG_DIR"
LOG_FILE="${LOG_DIR}/gatekeeper.log"
SOCKET="${GATEKEEPER_SOCKET:-unix:///tmp/osui.sock}"

if ! SOCKET_PATH="$(/usr/bin/python3 -P - "$SOCKET" <<'PY'
import sys
uri = (sys.argv[1] or "").strip()
if uri.startswith("unix://"):
    path = uri[len("unix://"):]
elif uri.startswith("unix:"):
    path = uri[len("unix:"):]
else:
    sys.exit(1)
if not path.startswith("/") or "\n" in path:
    sys.exit(1)
print(path)
PY
)"; then
  die "Invalid GATEKEEPER_SOCKET (expected unix:///path): ${SOCKET}"
fi

stock_ui_pids() {
  pgrep -u "$(id -u)" -f '^/usr/bin/python3 /usr/bin/opensnitch-ui( |$)' 2>/dev/null || true
}

# Prints: live | stale | missing | error (exit 2 on error). Only ECONNREFUSED
# proves a socket is stale; permission errors and timeouts are never treated
# as permission to remove it.
socket_state() {
  /usr/bin/python3 -P - "$SOCKET_PATH" <<'PY'
import errno, socket, sys
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(0.5)
try:
    s.connect(path)
    print("live")
except ConnectionRefusedError:
    print("stale")
except FileNotFoundError:
    print("missing")
except PermissionError:
    print("error")
    sys.exit(2)
except OSError as exc:
    if exc.errno == errno.ECONNREFUSED:
        print("stale")
    elif exc.errno == errno.ENOENT:
        print("missing")
    else:
        print("error")
        sys.exit(2)
finally:
    s.close()
PY
}

socket_live() {
  local state
  state="$(socket_state)" || return 1
  [[ "$state" == "live" ]]
}

log "Repository: $REPO_DIR"
log "Backup directory: $BACKUP_DIR"

[[ -x "${REPO_DIR}/scripts/gatekeeper" ]] || die "Launcher ${REPO_DIR}/scripts/gatekeeper not found or not executable"

# Sanity check imports before touching the stock UI.
log "Checking Gatekeeper imports…"
if ! PYTHONPATH="$REPO_DIR" QT_QPA_PLATFORM=offscreen /usr/bin/python3 -P -c \
  "import gatekeeper.daemon_server, gatekeeper.gui.application, gatekeeper.gui.main_window" >/dev/null 2>&1; then
  PYTHONPATH="$REPO_DIR" QT_QPA_PLATFORM=offscreen /usr/bin/python3 -P -c \
    "import gatekeeper.daemon_server, gatekeeper.gui.application, gatekeeper.gui.main_window" || true
  die "Gatekeeper failed to import; aborting before touching the stock UI."
fi

if [[ "$ASSUME_YES" -ne 1 ]]; then
  cat <<EOF

Gatekeeper cutover will:
  * back up OpenSnitch configs/rules/settings to:
      $BACKUP_DIR
  * stop the stock OpenSnitch UI process (NOT opensnitchd)
  * disable the stock UI autostart and install Gatekeeper's launcher/autostart
  * start Gatekeeper in the background tray and verify the daemon reconnects
  * NOT modify opensnitchd, nftables/UFW, existing rules, or remote-access sessions

Rollback script: ${REPO_DIR}/scripts/rollback.sh --backup-dir "$BACKUP_DIR"
Type 'cutover' to continue: 
EOF
  read -r reply
  [[ "$reply" == "cutover" ]] || die "Aborted by user."
fi

log "Requesting sudo for read-only backup of /etc/opensnitchd and hash verification…"
sudo -v || die "sudo is required to back up /etc/opensnitchd."

# --- Backup ---------------------------------------------------------------
log "Backing up OpenSnitch config, rules and settings…"
mkdir -p "${BACKUP_DIR}/etc" "${BACKUP_DIR}/config" "${BACKUP_DIR}/autostart"
chmod 0700 "${BACKUP_DIR}/etc" "${BACKUP_DIR}/config" "${BACKUP_DIR}/autostart"

backup_etc_file() {
  local src="$1"
  if sudo test -e "$src"; then
    sudo cp -a "$src" "${BACKUP_DIR}/etc/$(basename "$src")"
    sudo sha256sum "$src" | sed "s#  .*#  ${src}#" >> "$MANIFEST"
    sudo stat -c '%u:%g %a %n' "$src" >> "${BACKUP_DIR}/etc/METADATA"
  else
    log "  (optional) $src not present"
  fi
}

backup_etc_file /etc/opensnitchd/default-config.json
backup_etc_file /etc/opensnitchd/system-fw.json

if sudo test -d /etc/opensnitchd/rules; then
  sudo cp -a /etc/opensnitchd/rules "${BACKUP_DIR}/etc/rules"
  while IFS= read -r -d '' f; do
    sudo sha256sum "$f" >> "$MANIFEST"
  done < <(sudo find /etc/opensnitchd/rules -maxdepth 1 -type f -print0 | sort -z)
else
  log "  (optional) /etc/opensnitchd/rules not present"
fi

if [[ -f "${HOME}/.config/opensnitch/settings.conf" ]]; then
  cp -a "${HOME}/.config/opensnitch/settings.conf" "${BACKUP_DIR}/config/settings.conf"
  sha256sum "${HOME}/.config/opensnitch/settings.conf" >> "$MANIFEST"
fi

if [[ -f "${HOME}/.config/autostart/opensnitch_ui.desktop" ]]; then
  cp -a "${HOME}/.config/autostart/opensnitch_ui.desktop" "${BACKUP_DIR}/autostart/opensnitch_ui.desktop"
  sha256sum "${HOME}/.config/autostart/opensnitch_ui.desktop" >> "$MANIFEST"
fi

if [[ -f "${HOME}/.config/autostart/gatekeeper.desktop" ]]; then
  cp -a "${HOME}/.config/autostart/gatekeeper.desktop" "${BACKUP_DIR}/autostart/gatekeeper.desktop.pre-existing"
fi

# Keep root-owned /etc backups with their original ownership and modes so a
# later --restore-configs can put them back faithfully. The backup directory
# itself is 0700; never chmod/chown files that did not come from this run.
chmod 0600 "$MANIFEST" 2>/dev/null || true
log "Backup complete (manifest: $MANIFEST)"

# --- Stop stock UI --------------------------------------------------------
pids="$(stock_ui_pids)"
if [[ -n "$pids" ]]; then
  log "Stopping stock OpenSnitch UI (pids: $pids)…"
  kill -TERM $pids 2>/dev/null || true
  for _ in $(seq 1 30); do
    [[ -z "$(stock_ui_pids)" ]] && break
    sleep 0.2
  done
  if [[ -n "$(stock_ui_pids)" ]]; then
    log "Stock UI did not exit after TERM; sending KILL…"
    kill -KILL $(stock_ui_pids) 2>/dev/null || true
    sleep 0.5
  fi
else
  log "Stock OpenSnitch UI was not running."
fi
if [[ -n "$(stock_ui_pids)" ]]; then
  die "Could not stop the stock OpenSnitch UI."
fi

# From here on the stock UI is stopped: any failure must print consistent
# recovery instructions, whether it exits via die, set -e, or a signal.
cutover_failed() {
  local status="$1"
  if [[ -n "${AUTOSTART_TMP:-}" ]]; then
    rm -f -- "$AUTOSTART_TMP" || true
  fi
  if [[ "$status" -ne 0 ]]; then
    log "WARNING: cutover failed after the stock OpenSnitch UI was stopped (exit ${status})."
    log "Recovery: ${REPO_DIR}/scripts/rollback.sh --backup-dir \"${BACKUP_DIR}\""
    log "Gatekeeper log: ${LOG_FILE}"
  fi
}
trap 'cutover_failed $?' EXIT

# Do not delete the socket blindly: Gatekeeper verifies stale sockets itself.
if ! sock_state="$(socket_state)"; then
  die "Cannot probe existing socket ${SOCKET_PATH}; refusing to start Gatekeeper."
fi
if [[ "$sock_state" == "live" ]]; then
  die "Something is still listening on ${SOCKET_PATH}; refusing to start Gatekeeper."
fi

# --- Disable stock autostart, install Gatekeeper --------------------------
if [[ -f "${HOME}/.config/autostart/opensnitch_ui.desktop" ]]; then
  mv "${HOME}/.config/autostart/opensnitch_ui.desktop" \
     "${HOME}/.config/autostart/opensnitch_ui.desktop.disabled"
  log "Disabled stock UI autostart (renamed to opensnitch_ui.desktop.disabled)."
fi

bash "${REPO_DIR}/scripts/install-local.sh"

mkdir -p "${HOME}/.config/autostart"
AUTOSTART_TMP="$(mktemp "${HOME}/.config/autostart/.gatekeeper.desktop.XXXXXX")"
cat > "$AUTOSTART_TMP" <<EOF
[Desktop Entry]
Type=Application
Name=Gatekeeper
GenericName=Application Firewall
Comment=Consumer-friendly firewall frontend for OpenSnitch
Exec="${REPO_DIR}/scripts/gatekeeper" --background
Icon=gatekeeper
Terminal=false
Categories=System;Security;Monitor;Network;
X-GNOME-Autostart-Delay=3
X-GNOME-Autostart-enabled=true
EOF
chmod 0644 "$AUTOSTART_TMP"
mv -fT -- "$AUTOSTART_TMP" "${HOME}/.config/autostart/gatekeeper.desktop"
AUTOSTART_TMP=""
log "Installed Gatekeeper autostart entry."

# --- Start Gatekeeper -----------------------------------------------------
: > "$LOG_FILE"
chmod 0600 "$LOG_FILE" 2>/dev/null || true
log "Starting Gatekeeper in the background tray…"
nohup "${REPO_DIR}/scripts/gatekeeper" --background --debug >> "$LOG_FILE" 2>&1 &
GK_PID=$!
echo "$GK_PID" > "${LOG_DIR}/gatekeeper.pid"

started=0
for _ in $(seq 1 75); do
  if socket_live; then
    started=1
    break
  fi
  if ! kill -0 "$GK_PID" 2>/dev/null; then
    break
  fi
  sleep 0.2
done
if [[ "$started" -ne 1 ]]; then
  log "Gatekeeper log tail:"
  tail -n 40 "$LOG_FILE" >&2 || true
  die "Gatekeeper did not start listening on ${SOCKET_PATH}. The stock UI is stopped; roll back with: ${REPO_DIR}/scripts/rollback.sh --backup-dir \"$BACKUP_DIR\""
fi

owner="$(stat -c '%u' "$SOCKET_PATH")"
mode="$(stat -c '%a' "$SOCKET_PATH")"
log "Socket ${SOCKET_PATH}: owner=${owner} (you=$(id -u)) mode=${mode}"
if [[ "$owner" != "$(id -u)" || "$mode" != "640" ]]; then
  die "Socket ownership/permissions are wrong (expected owner $(id -u), mode 640)."
fi

# Wait for opensnitchd to reconnect and subscribe.
connected=0
for _ in $(seq 1 100); do
  if grep -q "node notifications stream online" "$LOG_FILE" 2>/dev/null; then
    connected=1
    break
  fi
  if grep -q "node subscribed" "$LOG_FILE" 2>/dev/null; then
    connected=1
    break
  fi
  sleep 0.2
done
if [[ "$connected" -ne 1 ]]; then
  log "Warning: did not see opensnitchd subscribe in the Gatekeeper log yet."
  log "Check: tail -f $LOG_FILE"
  log "The stock UI is stopped; roll back with: ${REPO_DIR}/scripts/rollback.sh --backup-dir \"$BACKUP_DIR\""
  exit 1
fi
log "opensnitchd reconnected to Gatekeeper."

# --- Verify configuration / rules unchanged -------------------------------
log "Verifying /etc/opensnitchd config and rules are unchanged…"
check_failed=0
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  # Only check root-owned /etc files here; settings.conf may be touched by the
  # stock UI's own shutdown handling and is reported separately.
  if [[ "$line" == *"  /etc/opensnitchd/"* ]]; then
    if ! sudo sha256sum -c --status <<<"$line"; then
      log "CHANGED: $line"
      check_failed=1
    fi
  fi
done < "$MANIFEST"
if [[ "$check_failed" -ne 0 ]]; then
  log "WARNING: OpenSnitch config/rules changed during cutover. Backup is at $BACKUP_DIR."
  log "Roll back with: ${REPO_DIR}/scripts/rollback.sh --backup-dir \"$BACKUP_DIR\" --restore-configs"
  exit 1
fi
log "Config and existing rules are unchanged."

settings_path="${HOME}/.config/opensnitch/settings.conf"
if [[ -f "$settings_path" ]] && grep -qF "  ${settings_path}" "$MANIFEST"; then
  if ! grep -F "  ${settings_path}" "$MANIFEST" | sha256sum -c --status -; then
    log "Note: ${settings_path} changed (often just UI geometry on exit)."
  fi
fi

cat <<EOF

[cutover] Gatekeeper is running (pid ${GK_PID}) and connected to opensnitchd.
  Log:         $LOG_FILE
  Backup:      $BACKUP_DIR
  Rollback:    ${REPO_DIR}/scripts/rollback.sh --backup-dir "$BACKUP_DIR"
  Open window: click the Gatekeeper tray icon or run: ${REPO_DIR}/scripts/gatekeeper

Reminder: pending connections wait for your explicit click; there are no timed
auto-decisions. Test new permissions only on harmless destinations, never on
SSH, remote-access sessions, or apps you rely on for connectivity.
EOF
