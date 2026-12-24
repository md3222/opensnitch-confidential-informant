#!/usr/bin/env bash
# Roll back from Gatekeeper to the stock OpenSnitch UI.
# By default this only swaps the UI back; existing rules are left untouched.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_NAME="$(basename "$0")"
ASSUME_YES=0
BACKUP_DIR=""
RESTORE_CONFIGS=0
SOCKET="${GATEKEEPER_SOCKET:-unix:///tmp/osui.sock}"

log() { printf '[rollback] %s\n' "$*"; }
die() { printf '[rollback] ERROR: %s\n' "$*" >&2; exit 1; }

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

# Same XDG paths used by install-local.sh so rollback removes the artifacts
# that were actually installed.
DATA_HOME="${XDG_DATA_HOME:-}"
if [[ -z "$DATA_HOME" || "$DATA_HOME" != /* ]]; then
  DATA_HOME="${HOME}/.local/share"
fi
resolve_desktop_dir() {
  local dir=""
  if command -v xdg-user-dir >/dev/null 2>&1; then
    dir="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
  fi
  if [[ -z "$dir" && -n "${XDG_DESKTOP_DIR:-}" ]]; then
    dir="${XDG_DESKTOP_DIR}"
  fi
  if [[ -z "$dir" || "$dir" != /* || "$dir" == "$HOME" ]]; then
    dir="${HOME}/Desktop"
  fi
  printf '%s\n' "$dir"
}
DESKTOP_DIR="$(resolve_desktop_dir)"

usage() {
  cat <<EOF
Usage: $SCRIPT_NAME [--yes] [--backup-dir DIR] [--restore-configs]

  --yes              Skip confirmation.
  --backup-dir DIR   Backup created by backup-cutover.sh (for restoring autostart
                     and, with --restore-configs, the config/settings backup).
  --restore-configs  Also restore default-config.json, system-fw.json and
                     settings.conf from the backup (requires sudo). Rules are
                     NOT overwritten by default so permissions created since the
                     cutover are preserved.

Stops Gatekeeper, restores/renables the stock OpenSnitch UI autostart, starts
/usr/bin/opensnitch-ui and verifies it is listening on ${SOCKET_PATH}.
Never stops/restarts opensnitchd or edits nftables/UFW.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1; shift ;;
    --backup-dir) BACKUP_DIR="${2:?missing backup dir}"; shift 2 ;;
    --backup-dir=*) BACKUP_DIR="${1#*=}"; shift ;;
    --restore-configs) RESTORE_CONFIGS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

gatekeeper_pids() {
  local py_re='(^|/)python3(\.[0-9]+|[0-9]+(\.[0-9]+)?)?( -[^ ]+)* -m gatekeeper( |$)'
  {
    pgrep -u "$(id -u)" -f "$py_re" 2>/dev/null || true
    local pidfile="${HOME}/.cache/gatekeeper/gatekeeper.pid" pid=""
    if [[ -f "$pidfile" ]]; then
      pid="$(cat "$pidfile" 2>/dev/null || true)"
      if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
        if ps -p "$pid" -o args= 2>/dev/null | grep -Eq "$py_re"; then
          printf '%s\n' "$pid"
        fi
      fi
    fi
  } | sort -u
}

stock_ui_pids() {
  pgrep -u "$(id -u)" -f '^/usr/bin/python3 /usr/bin/opensnitch-ui( |$)' 2>/dev/null || true
}

# Prints: live | stale | missing | error (exit 2 on error). Only ECONNREFUSED
# proves a socket is stale; permission errors and timeouts never authorize
# deleting the path.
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

# Remove a stale socket only after verifying it is our own socket, probing it
# as stale, and confirming the same inode is still there before unlinking.
cleanup_stale_socket() {
  /usr/bin/python3 -P - "$SOCKET_PATH" <<'PY'
import errno, os, socket, stat, sys
path = sys.argv[1]
if not os.path.lexists(path):
    sys.exit(0)
st = os.lstat(path)
uid = os.getuid()
if not stat.S_ISSOCK(st.st_mode) or st.st_uid != uid:
    print("not an owned socket", file=sys.stderr)
    sys.exit(1)
probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
probe.settimeout(0.5)
try:
    probe.connect(path)
    sys.exit(2)  # live after all
except ConnectionRefusedError:
    pass
except FileNotFoundError:
    sys.exit(0)
except PermissionError:
    sys.exit(1)
except OSError as exc:
    if exc.errno == errno.ECONNREFUSED:
        pass
    elif exc.errno == errno.ENOENT:
        sys.exit(0)
    else:
        sys.exit(1)
finally:
    probe.close()
st2 = os.lstat(path)
if (
    not stat.S_ISSOCK(st2.st_mode)
    or st2.st_uid != uid
    or (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino)
):
    print("socket changed while checking", file=sys.stderr)
    sys.exit(1)
os.unlink(path)
PY
}

if [[ "$ASSUME_YES" -ne 1 ]]; then
  cat <<EOF
Rollback will:
  * stop Gatekeeper (NOT opensnitchd)
  * restore the stock OpenSnitch UI autostart and start /usr/bin/opensnitch-ui
  * leave existing rules untouched unless --restore-configs is passed
  * NOT touch nftables/UFW or active remote-access sessions
Type 'rollback' to continue: 
EOF
  read -r reply
  [[ "$reply" == "rollback" ]] || die "Aborted by user."
fi

# --- Preflight before stopping anything ----------------------------------
[[ -x /usr/bin/opensnitch-ui ]] || die "/usr/bin/opensnitch-ui is missing or not executable; refusing to stop Gatekeeper."

if [[ "$RESTORE_CONFIGS" -eq 1 ]]; then
  [[ -n "$BACKUP_DIR" ]] || die "--restore-configs requires --backup-dir"
  [[ -d "${BACKUP_DIR}/etc" ]] || die "Backup directory ${BACKUP_DIR}/etc not found"
  sudo -v || die "sudo is required for --restore-configs (preflight failed; Gatekeeper left running)."
fi

# --- Stop Gatekeeper ------------------------------------------------------
pids="$(gatekeeper_pids)"
if [[ -n "$pids" ]]; then
  log "Stopping Gatekeeper (pids: $pids)…"
  kill -TERM $pids 2>/dev/null || true
  for _ in $(seq 1 40); do
    [[ -z "$(gatekeeper_pids)" ]] && break
    sleep 0.2
  done
  if [[ -n "$(gatekeeper_pids)" ]]; then
    log "Gatekeeper did not exit after TERM; sending KILL…"
    kill -KILL $(gatekeeper_pids) 2>/dev/null || true
    sleep 0.5
  fi
else
  log "Gatekeeper was not running."
fi
[[ -z "$(gatekeeper_pids)" ]] || die "Could not stop Gatekeeper."

if ! state="$(socket_state)"; then
  die "Cannot probe existing socket ${SOCKET_PATH}; refusing to touch it or start the stock UI."
fi
if [[ "$state" == "live" ]]; then
  die "Something is still listening on ${SOCKET_PATH}; refusing to start stock UI."
fi
if [[ "$state" == "stale" ]]; then
  cleanup_stale_socket || die "Refusing to remove unsafe/unexpected file at socket path ${SOCKET_PATH}"
  log "Removed stale socket ${SOCKET_PATH}."
fi

# --- Restore autostart ----------------------------------------------------
STOCK_AUTOSTART="${HOME}/.config/autostart/opensnitch_ui.desktop"
DISABLED="${STOCK_AUTOSTART}.disabled"
AUTOSTART_DIR="${HOME}/.config/autostart"
mkdir -p "$AUTOSTART_DIR"
if [[ -f "$DISABLED" ]]; then
  mv "$DISABLED" "$STOCK_AUTOSTART"
  log "Restored stock autostart entry."
elif [[ -n "$BACKUP_DIR" && -f "${BACKUP_DIR}/autostart/opensnitch_ui.desktop" ]]; then
  cp -a "${BACKUP_DIR}/autostart/opensnitch_ui.desktop" "$STOCK_AUTOSTART"
  log "Restored stock autostart entry from backup."
else
  log "No stock autostart backup found; leaving autostart as-is."
fi

GATEKEEPER_AUTOSTART="${AUTOSTART_DIR}/gatekeeper.desktop"
GATEKEEPER_AUTOSTART_DISABLED="${GATEKEEPER_AUTOSTART}.disabled"
if [[ -n "$BACKUP_DIR" && -f "${BACKUP_DIR}/autostart/gatekeeper.desktop.pre-existing" ]]; then
  rm -f -- "$GATEKEEPER_AUTOSTART" "$GATEKEEPER_AUTOSTART_DISABLED"
  cp -a -- "${BACKUP_DIR}/autostart/gatekeeper.desktop.pre-existing" "$GATEKEEPER_AUTOSTART"
  log "Restored pre-existing Gatekeeper autostart entry from backup."
else
  if [[ -L "$GATEKEEPER_AUTOSTART" || -f "$GATEKEEPER_AUTOSTART" ]]; then
    rm -f -- "$GATEKEEPER_AUTOSTART"
    log "Removed Gatekeeper autostart entry."
  fi
  rm -f -- "$GATEKEEPER_AUTOSTART_DISABLED"
fi

# --- Clean up Gatekeeper-installed launcher/menu/desktop artifacts --------
remove_gatekeeper_artifact() {
  local path="$1"
  if [[ -L "$path" || -f "$path" ]]; then
    rm -f -- "$path"
    log "Removed Gatekeeper artifact: ${path}"
  fi
}
remove_gatekeeper_artifact "${HOME}/.local/bin/gatekeeper"
remove_gatekeeper_artifact "${DATA_HOME}/applications/gatekeeper.desktop"
remove_gatekeeper_artifact "${DESKTOP_DIR}/Gatekeeper.desktop"
remove_gatekeeper_artifact "${DATA_HOME}/icons/hicolor/256x256/apps/gatekeeper.png"

# --- Start stock UI -------------------------------------------------------
log "Starting stock OpenSnitch UI…"
nohup /usr/bin/opensnitch-ui >/dev/null 2>&1 &
for _ in $(seq 1 75); do
  if socket_live; then
    break
  fi
  sleep 0.2
done
if ! socket_live; then
  die "Stock OpenSnitch UI did not start listening on ${SOCKET_PATH}."
fi
if [[ -z "$(stock_ui_pids)" ]]; then
  die "Stock OpenSnitch UI socket is live but process not found."
fi
owner="$(stat -c '%u' "$SOCKET_PATH")"
mode="$(stat -c '%a' "$SOCKET_PATH")"
log "Stock UI is listening on ${SOCKET_PATH} (owner=${owner}, mode=${mode})."

# --- Optional config restore (after UI is back up) -----------------------
if [[ "$RESTORE_CONFIGS" -eq 1 ]]; then
  log "Restoring OpenSnitch config/settings from ${BACKUP_DIR}/etc (rules untouched)…"
  restore_failed=0
  for f in default-config.json system-fw.json; do
    src="${BACKUP_DIR}/etc/${f}"
    [[ -f "$src" ]] || continue
    dst="/etc/opensnitchd/${f}"
    meta=""
    if [[ -f "${BACKUP_DIR}/etc/METADATA" ]]; then
      meta="$(sudo awk -v target="$dst" '$3 == target {print $1, $2; exit}' "${BACKUP_DIR}/etc/METADATA" || true)"
    fi
    if [[ -n "$meta" ]]; then
      spec="${meta%% *}"
      mode_bits="${meta##* }"
      if ! sudo install -o "${spec%%:*}" -g "${spec##*:}" -m "$mode_bits" "$src" "$dst"; then
        log "WARNING: could not restore ${dst}."
        restore_failed=1
      fi
    else
      if ! sudo cp -a "$src" "$dst"; then
        log "WARNING: could not restore ${dst}."
        restore_failed=1
      fi
    fi
  done
  if [[ -f "${BACKUP_DIR}/config/settings.conf" ]]; then
    mkdir -p "${HOME}/.config/opensnitch"
    cp -a "${BACKUP_DIR}/config/settings.conf" "${HOME}/.config/opensnitch/settings.conf" || {
      log "WARNING: could not restore ~/.config/opensnitch/settings.conf."
      restore_failed=1
    }
  fi
  if [[ "$restore_failed" -ne 0 ]]; then
    die "Stock UI is running, but some config files could not be restored. Review the warnings above."
  fi
  log "Config restored. opensnitchd was not restarted; restart it manually only if required."
fi

log "Existing rules were not modified. Rollback complete."
