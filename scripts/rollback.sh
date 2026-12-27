#!/usr/bin/env bash
# Roll back from Gatekeeper to the stock OpenSnitch UI.
# By default this only swaps the UI back; existing rules are left untouched.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_NAME="$(basename "$0")"
PYTHON_BIN="/usr/bin/python3"
STOCK_UI_BIN="${GATEKEEPER_STOCK_UI:-/usr/bin/opensnitch-ui}"
ETC_DIR="${GATEKEEPER_ETC_DIR:-/etc/opensnitchd}"
DEFAULT_SOCKET_URI="${GATEKEEPER_DEFAULT_SOCKET:-unix:///tmp/osui.sock}"
SOCKET="${GATEKEEPER_SOCKET:-$DEFAULT_SOCKET_URI}"
POLL="${GATEKEEPER_POLL_INTERVAL:-0.2}"
CONFIG_HOME="${XDG_CONFIG_HOME:-}"
if [[ -z "$CONFIG_HOME" || "$CONFIG_HOME" != /* ]]; then
  CONFIG_HOME="${HOME}/.config"
fi
AUTOSTART_DIR="${CONFIG_HOME}/autostart"
STOCK_AUTOSTART="${AUTOSTART_DIR}/opensnitch_ui.desktop"
DISABLED="${STOCK_AUTOSTART}.disabled"
DISABLED_MARKER="${DISABLED}.gatekeeper-managed"
GATEKEEPER_AUTOSTART="${AUTOSTART_DIR}/gatekeeper.desktop"
GATEKEEPER_AUTOSTART_DISABLED="${GATEKEEPER_AUTOSTART}.disabled"
SETTINGS_PATH="${CONFIG_HOME}/opensnitch/settings.conf"

ASSUME_YES=0
BACKUP_DIR=""
RESTORE_CONFIGS=0

log() { printf '[rollback] %s\n' "$*"; }
die() { printf '[rollback] ERROR: %s\n' "$*" >&2; exit 1; }

resolve_socket_path() {
  "$PYTHON_BIN" -P - "$1" <<'PY'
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
}

# Same XDG paths used by install-local.sh so rollback removes the artifacts
# that were actually installed (including an XDG_DATA_DIRS fallback).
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
STATE_HOME="${XDG_STATE_HOME:-}"
if [[ -z "$STATE_HOME" || "$STATE_HOME" != /* ]]; then
  STATE_HOME="${HOME}/.local/state"
fi
STATE_DIR="${STATE_HOME}/gatekeeper"
STATE_FILE="${STATE_DIR}/install-state.json"
STATE_BACKUP_DIR="${STATE_DIR}/backups"

usage() {
  cat <<EOF
Usage: $SCRIPT_NAME [--yes] [--backup-dir DIR] [--restore-configs]

  --yes              Skip confirmation.
  --backup-dir DIR   Backup created by backup-cutover.sh (for restoring autostart
                     and, with --restore-configs, the config/settings backup).
                     XDG_CONFIG_HOME is honored for autostart/settings paths
                     (default: ~/.config).
  --restore-configs  Also restore default-config.json, system-fw.json and
                     settings.conf from the backup (requires sudo). Configs and
                     settings are restored BEFORE the stock UI starts. Rules in
                     the backup (${ETC_DIR}/rules) are NOT restored by this flag;
                     restore those manually only if you really want to discard
                     permissions created since the cutover.

Stops Gatekeeper, restores/renables the stock OpenSnitch UI autostart (keeping
a pre-existing disabled stock entry disabled and removing only Gatekeeper's
managed autostart), cleans up Gatekeeper's installed launcher/menu/icon/shortcut
(all recorded install paths; restoring any pre-existing files backed up by
install-local.sh), starts $STOCK_UI_BIN and verifies
it is listening on ${SOCKET_PATH:-$SOCKET}. Rollback requires the stock UI
socket (${DEFAULT_SOCKET_URI}); custom GATEKEEPER_SOCKET values are refused
because the stock UI cannot be pointed at a custom socket. Never stops/restarts
opensnitchd or edits nftables/UFW.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1; shift ;;
    --backup-dir)
      [[ $# -ge 2 && -n "$2" ]] || { echo "Missing value for --backup-dir" >&2; usage >&2; exit 2; }
      BACKUP_DIR="$2"; shift 2 ;;
    --backup-dir=*)
      BACKUP_DIR="${1#*=}"
      [[ -n "$BACKUP_DIR" ]] || { echo "Missing value for --backup-dir" >&2; usage >&2; exit 2; }
      shift ;;
    --restore-configs) RESTORE_CONFIGS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! SOCKET_PATH="$(resolve_socket_path "$SOCKET")"; then
  die "Invalid GATEKEEPER_SOCKET (expected unix:///path): ${SOCKET}"
fi
if ! DEFAULT_SOCKET_PATH="$(resolve_socket_path "$DEFAULT_SOCKET_URI")"; then
  die "Invalid GATEKEEPER_DEFAULT_SOCKET (expected unix:///path): ${DEFAULT_SOCKET_URI}"
fi
if [[ "$SOCKET_PATH" != "$DEFAULT_SOCKET_PATH" ]]; then
  die "Rollback requires the stock UI socket (${DEFAULT_SOCKET_URI}), not custom GATEKEEPER_SOCKET=${SOCKET}. The stock OpenSnitch UI cannot be pointed at a custom socket; stop Gatekeeper and run ${STOCK_UI_BIN} manually if you need that."
fi
if [[ "$ETC_DIR" != /* ]]; then
  die "GATEKEEPER_ETC_DIR must be an absolute path."
fi
if ! [[ "$POLL" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
  die "GATEKEEPER_POLL_INTERVAL must be a number."
fi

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
  "$PYTHON_BIN" -P - "$STOCK_UI_BIN" <<'PY'
import os
import sys

target = sys.argv[1]
me = os.getpid()
try:
    entries = os.listdir("/proc")
except OSError:
    raise SystemExit(0)
for name in entries:
    if not name.isdigit():
        continue
    pid = int(name)
    if pid == me:
        continue
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            raw = handle.read()
    except OSError:
        continue
    if not raw:
        continue
    argv = [part.decode("utf-8", "surrogateescape") for part in raw.split(b"\0") if part]
    if len(argv) >= 2 and os.path.basename(argv[0]).startswith("python3") and argv[1] == target:
        print(pid)
PY
}

# Prints: live | stale | missing | error (exit 2 on error). Only ECONNREFUSED
# proves a socket is stale; permission errors and timeouts never authorize
# deleting the path.
socket_state() {
  "$PYTHON_BIN" -P - "$SOCKET_PATH" <<'PY'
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
  "$PYTHON_BIN" -P - "$SOCKET_PATH" <<'PY'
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

is_managed_gatekeeper_autostart() {
  local path="$1"
  "$PYTHON_BIN" -P - "$path" "$REPO_DIR" <<'PY'
import re
import sys

path, repo = sys.argv[1:3]
try:
    with open(path, encoding="utf-8", errors="replace") as handle:
        lines = [line.rstrip("\r\n") for line in handle]
except OSError:
    sys.exit(1)
stripped = [line.strip() for line in lines if line.strip()]
if "X-Gatekeeper-Managed=true" in stripped:
    sys.exit(0)
required = {
    "[Desktop Entry]",
    "Type=Application",
    "Name=Gatekeeper",
    "GenericName=Application Firewall",
    "Comment=Consumer-friendly firewall frontend for OpenSnitch",
    "Icon=gatekeeper",
    "Terminal=false",
    "X-GNOME-Autostart-Delay=3",
    "X-GNOME-Autostart-enabled=true",
}
category_lines = {
    "Categories=System;Security;Monitor;",
    "Categories=System;Security;Monitor;Network;",
}
exec_re = re.compile(
    r'^Exec="[^"\n]+/scripts/gatekeeper"(?: --socket "unix:[^"\n]+")? --background$'
)
if not stripped or stripped[0] != "[Desktop Entry]":
    sys.exit(1)
remaining = set(stripped)
if not required.issubset(remaining):
    sys.exit(1)
remaining -= required
categories = remaining & category_lines
if len(categories) != 1:
    sys.exit(1)
remaining -= categories
matches = [line for line in remaining if exec_re.match(line)]
if len(matches) != 1:
    sys.exit(1)
remaining.remove(matches[0])
sys.exit(0 if not remaining else 1)
PY
}

cleanup_installed_artifacts() {
  local output=""
  output="$("$PYTHON_BIN" -P - "$STATE_FILE" "$STATE_BACKUP_DIR" "$REPO_DIR" "$DESKTOP_DIR" "$DATA_HOME" "$HOME" 2>&1 <<'PY'
import hashlib
import json
import os
import shutil
import sys
import tempfile

state_file, backup_dir, repo_dir, desktop_dir, data_home, home = sys.argv[1:7]
messages = []


def emit(text):
    messages.append(text)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def atomic_restore(backup, dest):
    parent = os.path.dirname(dest)
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".gatekeeper-restore.", dir=parent)
    os.close(fd)
    try:
        shutil.copy2(backup, tmp)
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def legacy_cleanup():
    expected_target = os.path.join(repo_dir, "scripts", "gatekeeper")
    expected_exec = f'Exec="{expected_target}"'
    launcher = os.path.join(home, ".local", "bin", "gatekeeper")
    try:
        if os.path.islink(launcher):
            target = os.readlink(launcher)
            if target == expected_target or os.path.realpath(launcher) == os.path.realpath(expected_target):
                os.unlink(launcher)
                emit(f"Removed Gatekeeper artifact: {launcher}")
    except OSError as exc:
        emit(f"Warning: could not inspect {launcher}: {exc}")

    # Legacy cleanup (no install state) only owns user-data-home and desktop
    # shortcut paths; never touch system XDG_DATA_DIRS applications menus.
    desktop_candidates = [
        os.path.join(data_home, "applications", "gatekeeper.desktop"),
        os.path.join(desktop_dir, "Gatekeeper.desktop"),
    ]
    seen = set()
    for desk in desktop_candidates:
        if desk in seen:
            continue
        seen.add(desk)
        if not os.path.isfile(desk) or os.path.islink(desk):
            continue
        try:
            with open(desk, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            continue
        if expected_exec in text or f"Exec={expected_target}" in text:
            try:
                os.unlink(desk)
                emit(f"Removed Gatekeeper artifact: {desk}")
            except OSError as exc:
                emit(f"Warning: could not remove {desk}: {exc}")

    # Legacy cleanup (no install state) only owns user-data-home artifacts.
    # Never delete an icon from system/data XDG_DATA_DIRS (for example a
    # package-owned /usr/share icon) based on PNG magic alone.
    def is_system_data_dir(path):
        norm = os.path.abspath(path)
        for prefix in ("/usr", "/lib", "/lib64", "/opt"):
            if norm == prefix or norm.startswith(prefix + "/"):
                return True
        return False

    if data_home and not is_system_data_dir(data_home):
        icon = os.path.join(
            data_home, "icons", "hicolor", "256x256", "apps", "gatekeeper.png"
        )
        if os.path.isfile(icon) and not os.path.islink(icon):
            try:
                with open(icon, "rb") as handle:
                    magic = handle.read(8)
            except OSError:
                magic = b""
            if magic.startswith(b"\x89PNG\r\n\x1a\n"):
                try:
                    os.unlink(icon)
                    emit(f"Removed Gatekeeper artifact: {icon}")
                except OSError as exc:
                    emit(f"Warning: could not remove {icon}: {exc}")


state = None
try:
    with open(state_file, encoding="utf-8") as handle:
        state = json.load(handle)
except FileNotFoundError:
    state = None
except (ValueError, OSError) as exc:
    emit(f"Warning: could not read install state {state_file}: {exc}")
    state = None

artifacts = state.get("artifacts") if isinstance(state, dict) else None
entries = []
if isinstance(artifacts, dict):
    for kind in sorted(artifacts):
        value = artifacts.get(kind)
        if isinstance(value, dict):
            entries.append((str(kind), value))
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    entries.append((str(kind), item))
previous = state.get("previous_artifacts") if isinstance(state, dict) else None
if isinstance(previous, list):
    for idx, item in enumerate(previous):
        if isinstance(item, dict):
            entries.append((str(item.get("kind") or f"previous-{idx}"), item))
if not entries:
    legacy_cleanup()
else:
    unresolved = False
    for kind, entry in entries:
        path = entry.get("path")
        atype = entry.get("type")
        backup = entry.get("backup")
        if not isinstance(path, str) or not os.path.isabs(path):
            emit(f"Warning: ignoring unsafe install-state path for {kind}")
            unresolved = True
            continue
        if backup is not None and not isinstance(backup, str):
            backup = None

        exists = os.path.lexists(path)
        if backup:
            if not os.path.isfile(backup):
                emit(f"Warning: backup for {path} is missing; leaving it untouched.")
                if exists:
                    unresolved = True
                continue
            current_is_ours = False
            if not exists:
                current_is_ours = True
            elif atype == "symlink":
                current_is_ours = bool(
                    os.path.islink(path) and os.readlink(path) == entry.get("target")
                )
            elif os.path.islink(path):
                current_is_ours = False
            elif os.path.isfile(path):
                current_is_ours = bool(
                    entry.get("sha256") and sha256(path) == entry.get("sha256")
                )
            if current_is_ours:
                try:
                    atomic_restore(backup, path)
                    os.unlink(backup)
                    emit(f"Restored pre-existing file: {path}")
                except OSError as exc:
                    emit(f"Warning: could not restore {path}: {exc}")
                    unresolved = True
            else:
                emit(
                    f"Warning: not restoring pre-existing {path}; current path changed "
                    f"since install (backup kept at {backup})."
                )
                unresolved = True
            continue

        if not exists:
            continue
        if atype == "symlink":
            if os.path.islink(path):
                target = os.readlink(path)
                if target == entry.get("target"):
                    try:
                        os.unlink(path)
                        emit(f"Removed Gatekeeper artifact: {path}")
                    except OSError as exc:
                        emit(f"Warning: could not remove {path}: {exc}")
                        unresolved = True
                else:
                    emit(f"Warning: leaving modified symlink: {path}")
                    unresolved = True
            else:
                emit(f"Warning: leaving non-symlink at {path}")
                unresolved = True
        else:
            if os.path.islink(path):
                emit(f"Warning: leaving unexpected symlink at {path}")
                unresolved = True
            elif os.path.isfile(path):
                if entry.get("sha256") and sha256(path) == entry.get("sha256"):
                    try:
                        os.unlink(path)
                        emit(f"Removed Gatekeeper artifact: {path}")
                    except OSError as exc:
                        emit(f"Warning: could not remove {path}: {exc}")
                        unresolved = True
                else:
                    emit(f"Warning: leaving modified file at {path}")
                    unresolved = True
            else:
                emit(f"Warning: leaving unexpected entry at {path}")
                unresolved = True

    if not unresolved:
        try:
            os.unlink(state_file)
        except OSError:
            pass
        for directory in (backup_dir, os.path.dirname(state_file)):
            try:
                os.rmdir(directory)
            except OSError:
                pass
        emit("Removed Gatekeeper install state.")

for line in messages:
    print(line)
PY
  )" || true
  local line
  while IFS= read -r line; do
    [[ -n "$line" ]] && log "$line"
  done <<< "$output"
  return 0
}

while [[ "$ASSUME_YES" -ne 1 ]]; do
  cat <<EOF
Rollback will:
  * stop Gatekeeper (NOT opensnitchd)
  * restore the stock OpenSnitch UI autostart and start $STOCK_UI_BIN
  * remove Gatekeeper's installed launcher/menu/icon/shortcut (restoring any
    pre-existing files install-local.sh backed up)
  * leave existing rules untouched even with --restore-configs (which restores
    config/settings before the stock UI starts)
  * NOT touch nftables/UFW or active remote-access sessions
Type 'rollback' to continue: 
EOF
  read -r reply
  [[ "$reply" == "rollback" ]] || die "Aborted by user."
  break
done

# --- Preflight before stopping anything ----------------------------------
[[ -x "$STOCK_UI_BIN" ]] || die "${STOCK_UI_BIN} is missing or not executable; refusing to stop Gatekeeper."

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
    sleep "$POLL"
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
case "$state" in
  live)
    die "Something is still listening on ${SOCKET_PATH}; refusing to start stock UI." ;;
  stale)
    cleanup_stale_socket || die "Refusing to remove unsafe/unexpected file at socket path ${SOCKET_PATH}"
    log "Removed stale socket ${SOCKET_PATH}." ;;
  missing)
    ;;
  *)
    die "Unexpected socket state (${state}) for ${SOCKET_PATH}." ;;
esac

# --- Restore configs/settings BEFORE the stock UI starts -------------------
restore_failed=0
if [[ "$RESTORE_CONFIGS" -eq 1 ]]; then
  log "Restoring OpenSnitch config/settings from ${BACKUP_DIR}/etc (rules untouched)…"
  for f in default-config.json system-fw.json; do
    src="${BACKUP_DIR}/etc/${f}"
    [[ -f "$src" ]] || continue
    dst="${ETC_DIR}/${f}"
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
    settings_dir="${CONFIG_HOME}/opensnitch"
    if ! mkdir -p "$settings_dir"; then
      log "WARNING: could not restore ${SETTINGS_PATH} (cannot create directory)."
      restore_failed=1
    elif ! settings_tmp="$(mktemp "${settings_dir}/.settings.conf.XXXXXX")"; then
      log "WARNING: could not restore ${SETTINGS_PATH} (cannot create temp file)."
      restore_failed=1
    elif cp -a "${BACKUP_DIR}/config/settings.conf" "$settings_tmp" && \
         mv -fT -- "$settings_tmp" "$SETTINGS_PATH"; then
      rm -f -- "$settings_tmp"
    else
      rm -f -- "$settings_tmp"
      log "WARNING: could not restore ${SETTINGS_PATH}."
      restore_failed=1
    fi
  fi
fi

# --- Restore autostart ----------------------------------------------------
mkdir -p "$AUTOSTART_DIR"
STOCK_BACKUP="${BACKUP_DIR:+${BACKUP_DIR}/autostart/opensnitch_ui.desktop}"
DISABLED_BACKUP="${BACKUP_DIR:+${BACKUP_DIR}/autostart/opensnitch_ui.desktop.disabled}"
if [[ -n "$BACKUP_DIR" && -f "$DISABLED_BACKUP" && -f "$STOCK_BACKUP" ]]; then
  # Both active and disabled stock entries existed before cutover: restore the
  # active entry and keep the original disabled entry disabled.
  cp -a "$STOCK_BACKUP" "$STOCK_AUTOSTART"
  cp -a "$DISABLED_BACKUP" "$DISABLED"
  rm -f -- "$DISABLED_MARKER"
  log "Restored stock autostart entry and preserved pre-existing disabled entry."
elif [[ -n "$BACKUP_DIR" && -f "$DISABLED_BACKUP" ]]; then
  # Only a pre-existing disabled stock entry existed before cutover. Never
  # activate it on rollback; restore its backed-up content and keep it disabled.
  cp -a "$DISABLED_BACKUP" "$DISABLED"
  rm -f -- "$DISABLED_MARKER"
  log "Preserved pre-existing disabled stock autostart entry."
elif [[ -f "$DISABLED" && -f "$DISABLED_MARKER" ]]; then
  # Only reactivate a disabled stock entry that cutover itself moved aside.
  mv -f "$DISABLED" "$STOCK_AUTOSTART"
  rm -f -- "$DISABLED_MARKER"
  log "Restored stock autostart entry."
elif [[ -n "$BACKUP_DIR" && -f "$STOCK_BACKUP" ]]; then
  cp -a "$STOCK_BACKUP" "$STOCK_AUTOSTART"
  rm -f -- "$DISABLED_MARKER"
  log "Restored stock autostart entry from backup."
elif [[ -f "$DISABLED" ]]; then
  # Unmarked disabled entry existed before any cutover; leave it disabled.
  log "Preserved pre-existing disabled stock autostart entry."
else
  log "No stock autostart backup found; leaving autostart as-is."
fi

if [[ -n "$BACKUP_DIR" && -f "${BACKUP_DIR}/autostart/gatekeeper.desktop.pre-existing" ]]; then
  if is_managed_gatekeeper_autostart "${BACKUP_DIR}/autostart/gatekeeper.desktop.pre-existing"; then
    rm -f -- "$GATEKEEPER_AUTOSTART" "$GATEKEEPER_AUTOSTART_DISABLED"
    log "Ignored managed Gatekeeper autostart backup; removed Gatekeeper autostart entry."
  else
    rm -f -- "$GATEKEEPER_AUTOSTART" "$GATEKEEPER_AUTOSTART_DISABLED"
    cp -a -- "${BACKUP_DIR}/autostart/gatekeeper.desktop.pre-existing" "$GATEKEEPER_AUTOSTART"
    log "Restored pre-existing Gatekeeper autostart entry from backup."
  fi
else
  if [[ -L "$GATEKEEPER_AUTOSTART" || -f "$GATEKEEPER_AUTOSTART" ]]; then
    rm -f -- "$GATEKEEPER_AUTOSTART"
    log "Removed Gatekeeper autostart entry."
  fi
  rm -f -- "$GATEKEEPER_AUTOSTART_DISABLED"
fi

# --- Clean up Gatekeeper-installed launcher/menu/desktop artifacts --------
cleanup_installed_artifacts

# --- Start stock UI -------------------------------------------------------
log "Starting stock OpenSnitch UI…"
nohup "$STOCK_UI_BIN" >/dev/null 2>&1 &
for _ in $(seq 1 75); do
  if socket_live; then
    break
  fi
  sleep "$POLL"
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

if [[ "$RESTORE_CONFIGS" -eq 1 ]]; then
  if [[ "$restore_failed" -ne 0 ]]; then
    die "Stock UI is running, but some config files could not be restored. Review the warnings above."
  fi
  log "Config restored. opensnitchd was not restarted; restart it manually only if required."
fi

log "Existing rules were not modified. Rollback complete."
