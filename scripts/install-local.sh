#!/usr/bin/env bash
# Install user-level launcher, application menu entry and desktop shortcut.
# Does not touch opensnitchd, firewall rules, or the stock OpenSnitch UI.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="/usr/bin/python3"

if ! "$PYTHON_BIN" -P -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
  echo "Python 3.11 or newer is required (python3 -P support); nothing was installed." >&2
  exit 1
fi

# Preflight runtime dependencies from a neutral cwd with -P so fake modules
# in the caller's directory cannot shadow the real Gatekeeper/OpenSnitch code.
# Nothing is written until this succeeds.
preflight_imports() {
  (
    cd /
    PYTHONPATH="${REPO_DIR}" QT_QPA_PLATFORM=offscreen \
      "$PYTHON_BIN" -P -c 'import PyQt5.QtWidgets; import gatekeeper.proto_bridge'
  )
}
if ! preflight_imports >/dev/null 2>&1; then
  preflight_imports >&2 || true
  echo "Gatekeeper dependencies are missing or failed to import (PyQt5 and OpenSnitch protobuf); nothing was installed." >&2
  exit 1
fi

LOCAL_BIN="${HOME}/.local/bin"

# Honor XDG_DATA_HOME (absolute paths only per the XDG Base Directory spec);
# fall back to ~/.local/share so existing installs keep the same paths.
DATA_HOME="${XDG_DATA_HOME:-}"
if [[ -z "$DATA_HOME" || "$DATA_HOME" != /* ]]; then
  DATA_HOME="${HOME}/.local/share"
fi
APPS_DIR="${DATA_HOME}/applications"
ICON_DIR="${DATA_HOME}/icons/hicolor/256x256/apps"
ICON_PATH="${ICON_DIR}/gatekeeper.png"

# Install state records the *actual* resolved install paths (including any
# XDG_DATA_DIRS fallback), installed digests and backups of pre-existing
# regular files. When an XDG path changes on reinstall, older path entries are
# retained in previous_artifacts (with their backups) so rollback.sh removes
# every installed artifact and restores the original pre-existing files.
STATE_HOME="${XDG_STATE_HOME:-}"
if [[ -z "$STATE_HOME" || "$STATE_HOME" != /* ]]; then
  STATE_HOME="${HOME}/.local/state"
fi
STATE_DIR="${STATE_HOME}/gatekeeper"
STATE_FILE="${STATE_DIR}/install-state.json"
STATE_BACKUP_DIR="${STATE_DIR}/backups"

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

# If the user data home cannot be created, try the first writable
# XDG_DATA_DIRS entry so menu/icon installs still work where practical.
if ! mkdir -p "$LOCAL_BIN" "$APPS_DIR" "$ICON_DIR" "$DESKTOP_DIR" 2>/dev/null; then
  IFS=':' read -r -a _xdg_data_dirs <<< "${XDG_DATA_DIRS:-/usr/local/share:/usr/share}"
  for _dir in "${_xdg_data_dirs[@]}"; do
    if [[ -n "$_dir" && "$_dir" == /* && -w "$_dir" ]]; then
      DATA_HOME="$_dir"
      APPS_DIR="${DATA_HOME}/applications"
      ICON_DIR="${DATA_HOME}/icons/hicolor/256x256/apps"
      ICON_PATH="${ICON_DIR}/gatekeeper.png"
      break
    fi
  done
  if ! mkdir -p "$LOCAL_BIN" "$APPS_DIR" "$ICON_DIR" "$DESKTOP_DIR"; then
    echo "Could not create the install directories (including XDG_DATA_DIRS fallback)." >&2
    exit 1
  fi
fi

if ! mkdir -p "$STATE_DIR" "$STATE_BACKUP_DIR"; then
  echo "Could not create install state directory ${STATE_DIR}." >&2
  exit 1
fi
chmod 0700 "$STATE_DIR" "$STATE_BACKUP_DIR" 2>/dev/null || true

LAUNCHER_PATH="${LOCAL_BIN}/gatekeeper"
LAUNCHER_TARGET="${REPO_DIR}/scripts/gatekeeper"
MENU_PATH="${APPS_DIR}/gatekeeper.desktop"
SHORTCUT_PATH="${DESKTOP_DIR}/Gatekeeper.desktop"

# Refuse to replace a directory before writing anything.
for dest in "$LAUNCHER_PATH" "$MENU_PATH" "$ICON_PATH" "$SHORTCUT_PATH"; do
  if [[ -d "$dest" && ! -L "$dest" ]]; then
    echo "Refusing to replace directory at ${dest}." >&2
    exit 1
  fi
done

# Return two lines: action (backup|managed|none) and a backup path (possibly
# empty). Existing foreign regular files are copied to the state backup
# directory before being replaced; symlinks are replaced without touching
# their targets. Reinstalls of Gatekeeper's own files keep any prior backup.
state_prepare() {
  local kind="$1" path="$2" atype="$3"
  "$PYTHON_BIN" -P - "$STATE_FILE" "$STATE_BACKUP_DIR" "$kind" "$path" "$atype" <<'PY'
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile

state_file, backup_dir, kind, path, atype = sys.argv[1:6]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def kind_entries(state, kind):
    """Return every remembered state entry for this artifact kind."""
    entries = []
    artifacts = state.get("artifacts") if isinstance(state, dict) else None
    if isinstance(artifacts, dict):
        value = artifacts.get(kind)
        if isinstance(value, dict):
            entries.append(value)
        elif isinstance(value, list):
            entries.extend(item for item in value if isinstance(item, dict))
    previous = state.get("previous_artifacts") if isinstance(state, dict) else None
    if isinstance(previous, list):
        for item in previous:
            if isinstance(item, dict) and item.get("kind") == kind:
                entries.append(item)
    return entries


try:
    with open(state_file, encoding="utf-8") as handle:
        state = json.load(handle)
    if not isinstance(state, dict):
        state = {}
except (FileNotFoundError, ValueError, OSError):
    state = {}

path_entries = [
    entry for entry in kind_entries(state, kind) if entry.get("path") == path
]
prev_backup = None
for entry in path_entries:
    candidate = entry.get("backup")
    if isinstance(candidate, str) and os.path.isfile(candidate):
        prev_backup = candidate
        break

action = "none"
backup = None

if os.path.lexists(path):
    if os.path.islink(path):
        current_target = os.readlink(path)
        managed = any(
            entry.get("path") == path
            and entry.get("type") == "symlink"
            and entry.get("target") == current_target
            for entry in path_entries
        )
        # Replacing a symlink is atomic and never touches its target.
        backup = prev_backup
        action = "managed" if (managed or prev_backup) else "none"
    elif os.path.isfile(path):
        current_sha = sha256(path)
        managed = any(
            entry.get("path") == path
            and entry.get("type") == "file"
            and entry.get("sha256") == current_sha
            for entry in path_entries
        )
        if managed:
            backup = prev_backup
            action = "managed" if prev_backup else "none"
        else:
            os.makedirs(backup_dir, mode=0o700, exist_ok=True)
            os.chmod(backup_dir, 0o700)
            fd, backup_path = tempfile.mkstemp(prefix=f"{kind}.", dir=backup_dir)
            os.close(fd)
            try:
                shutil.copy2(path, backup_path)
            except OSError:
                try:
                    os.unlink(backup_path)
                except OSError:
                    pass
                raise
            if (
                prev_backup
                and os.path.abspath(prev_backup) != os.path.abspath(backup_path)
            ):
                try:
                    os.unlink(prev_backup)
                except OSError:
                    pass
            backup = backup_path
            action = "backup"
    else:
        mode = os.lstat(path).st_mode
        if stat.S_ISDIR(mode):
            print(f"Refusing to replace directory at {path}", file=sys.stderr)
        else:
            print(f"Refusing to replace special file at {path}", file=sys.stderr)
        sys.exit(1)

print(action)
print(backup or "")
PY
}

state_record() {
  local kind="$1" path="$2" atype="$3" target="$4" backup="$5"
  "$PYTHON_BIN" -P - "$STATE_FILE" "$kind" "$path" "$atype" "$target" "$backup" "$DATA_HOME" "$DESKTOP_DIR" <<'PY'
import hashlib
import json
import os
import sys
import tempfile

state_file, kind, path, atype, target, backup, data_home, desktop_dir = sys.argv[1:9]


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


try:
    with open(state_file, encoding="utf-8") as handle:
        state = json.load(handle)
    if not isinstance(state, dict):
        state = {}
except (FileNotFoundError, ValueError, OSError):
    state = {}

artifacts = state.get("artifacts")
if not isinstance(artifacts, dict):
    artifacts = {}

previous = state.get("previous_artifacts")
previous_entries = [item for item in previous if isinstance(item, dict)] if isinstance(previous, list) else []

old = artifacts.get(kind)
if isinstance(old, dict):
    if old.get("path") != path:
        tagged = dict(old)
        tagged.setdefault("kind", kind)
        previous_entries.append(tagged)
elif isinstance(old, list):
    for item in old:
        if isinstance(item, dict) and item.get("path") != path:
            tagged = dict(item)
            tagged.setdefault("kind", kind)
            previous_entries.append(tagged)

entry = {"path": path, "type": atype}
if atype == "symlink":
    entry["target"] = target
else:
    entry["sha256"] = sha256(path)
if backup:
    entry["backup"] = backup

# Entries for changed XDG paths remain in previous_artifacts so rollback removes
# every installed artifact and restores the earliest pre-existing file backup.
# A new current entry supersedes any older history entry for the same path.
previous_entries = [
    item
    for item in previous_entries
    if not (item.get("kind") == kind and item.get("path") == path)
]
artifacts[kind] = entry
state = {
    "version": 1,
    "data_home": data_home,
    "desktop_dir": desktop_dir,
    "artifacts": artifacts,
}
if previous_entries:
    state["previous_artifacts"] = previous_entries
state_dir = os.path.dirname(state_file)
os.makedirs(state_dir, mode=0o700, exist_ok=True)
try:
    os.chmod(state_dir, 0o700)
except OSError:
    pass
fd, tmp = tempfile.mkstemp(prefix=".install-state.", dir=state_dir)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, state_file)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

prepare_and_record() {
  local kind="$1" path="$2" atype="$3" target="$4"
  local result action backup
  if ! result="$(state_prepare "$kind" "$path" "$atype")"; then
    echo "Could not prepare destination ${path}; aborting." >&2
    exit 1
  fi
  action="${result%%$'\n'*}"
  backup=""
  if [[ "$result" == *$'\n'* ]]; then
    backup="${result#*$'\n'}"
  fi
  if [[ "$action" == "backup" ]]; then
    echo "Backed up pre-existing file: ${path} -> ${backup}"
  fi
  PREPARED_BACKUP="$backup"
}

ICON_TMP=""
APPS_TMP=""
DESKTOP_TMP=""
LAUNCHER_TMP=""
cleanup_temps() {
  if [[ -n "$ICON_TMP" ]]; then
    rm -f -- "$ICON_TMP" || true
  fi
  if [[ -n "$APPS_TMP" ]]; then
    rm -f -- "$APPS_TMP" || true
  fi
  if [[ -n "$DESKTOP_TMP" ]]; then
    rm -f -- "$DESKTOP_TMP" || true
  fi
  if [[ -n "$LAUNCHER_TMP" ]]; then
    rm -f -- "$LAUNCHER_TMP" || true
  fi
  return 0
}
trap cleanup_temps EXIT

# Launcher: create a temporary symlink and atomically rename it over the
# destination (no rm -f window, and a symlink target is never followed).
prepare_and_record launcher "$LAUNCHER_PATH" symlink "$LAUNCHER_TARGET"
launcher_backup="$PREPARED_BACKUP"
launcher_tmp=""
for _ in $(seq 1 10); do
  candidate="${LOCAL_BIN}/.gatekeeper.$$.$RANDOM"
  if ln -s -- "$LAUNCHER_TARGET" "$candidate" 2>/dev/null; then
    LAUNCHER_TMP="$candidate"
    launcher_tmp="$candidate"
    break
  fi
done
if [[ -z "$launcher_tmp" ]]; then
  echo "Could not create temporary launcher symlink in ${LOCAL_BIN}." >&2
  exit 1
fi
mv -fT -- "$launcher_tmp" "$LAUNCHER_PATH"
LAUNCHER_TMP=""
state_record launcher "$LAUNCHER_PATH" symlink "$LAUNCHER_TARGET" "$launcher_backup"

# Generate a PNG application icon from the same painter used by the tray icon.
# Render into a temporary file in the destination directory, then atomically
# replace the destination with mv. If rendering is unavailable, fall back to
# the bundled icon asset (also installed through a temporary file).
icon_ok=0
ICON_TMP="$(mktemp "${ICON_DIR}/.gatekeeper-icon.XXXXXX")"
if (
  cd /
  PYTHONPATH="${REPO_DIR}" QT_QPA_PLATFORM=offscreen \
    "$PYTHON_BIN" -P - "$ICON_TMP" <<'PY'
import sys
from PyQt5.QtWidgets import QApplication
from gatekeeper.gui import icons

path = sys.argv[1]
app = QApplication([])
pix = icons.shield_pixmap("protected", 256)
if pix.isNull():
    sys.exit(1)
if not pix.save(path, "PNG"):
    sys.exit(1)
PY
); then
  if [[ -s "$ICON_TMP" ]]; then
    icon_ok=1
  fi
fi
if [[ "$icon_ok" -ne 1 ]]; then
  echo "Icon rendering failed; installing bundled icon." >&2
  rm -f -- "$ICON_TMP"
  ICON_TMP="$(mktemp "${ICON_DIR}/.gatekeeper-icon.XXXXXX")"
  install -m 0644 "${REPO_DIR}/assets/gatekeeper.png" "$ICON_TMP"
fi
prepare_and_record icon "$ICON_PATH" file ""
icon_backup="$PREPARED_BACKUP"
chmod 0644 "$ICON_TMP"
mv -fT -- "$ICON_TMP" "$ICON_PATH"
ICON_TMP=""
state_record icon "$ICON_PATH" file "" "$icon_backup"

APPS_TMP="$(mktemp "${APPS_DIR}/.gatekeeper.desktop.XXXXXX")"
cat > "$APPS_TMP" <<EOF
[Desktop Entry]
Type=Application
Name=Gatekeeper
GenericName=Application Firewall
Comment=Consumer-friendly firewall frontend for OpenSnitch
Exec="${REPO_DIR}/scripts/gatekeeper"
Icon=gatekeeper
Terminal=false
Categories=System;Security;Monitor;
Keywords=firewall;network;permissions;opensnitch;security;
StartupNotify=true
StartupWMClass=Gatekeeper
X-GNOME-UsesNotifications=true
EOF
prepare_and_record menu "$MENU_PATH" file ""
menu_backup="$PREPARED_BACKUP"
chmod 0644 "$APPS_TMP"
mv -fT -- "$APPS_TMP" "$MENU_PATH"
APPS_TMP=""
state_record menu "$MENU_PATH" file "" "$menu_backup"

# Desktop shortcut launches the visible window.
DESKTOP_TMP="$(mktemp "${DESKTOP_DIR}/.Gatekeeper.desktop.XXXXXX")"
cat > "$DESKTOP_TMP" <<EOF
[Desktop Entry]
Type=Application
Name=Gatekeeper
GenericName=Application Firewall
Comment=Consumer-friendly firewall frontend for OpenSnitch
Exec="${REPO_DIR}/scripts/gatekeeper"
Icon=gatekeeper
Terminal=false
Categories=System;Security;Monitor;
StartupNotify=true
StartupWMClass=Gatekeeper
X-GNOME-UsesNotifications=true
EOF
prepare_and_record shortcut "$SHORTCUT_PATH" file ""
shortcut_backup="$PREPARED_BACKUP"
chmod 0755 "$DESKTOP_TMP"
mv -fT -- "$DESKTOP_TMP" "$SHORTCUT_PATH"
DESKTOP_TMP=""
state_record shortcut "$SHORTCUT_PATH" file "" "$shortcut_backup"

echo "Installed: ${LAUNCHER_PATH}"
echo "Installed: ${MENU_PATH}"
echo "Installed: ${SHORTCUT_PATH}"
echo "Install state: ${STATE_FILE}"
