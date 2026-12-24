#!/usr/bin/env bash
# Install user-level launcher, application menu entry and desktop shortcut.
# Does not touch opensnitchd, firewall rules, or the stock OpenSnitch UI.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! /usr/bin/python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'; then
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
      /usr/bin/python3 -P -c 'import PyQt5.QtWidgets; import gatekeeper.proto_bridge'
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
  mkdir -p "$LOCAL_BIN" "$APPS_DIR" "$ICON_DIR" "$DESKTOP_DIR"
fi

ICON_TMP=""
APPS_TMP=""
DESKTOP_TMP=""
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
  return 0
}
trap cleanup_temps EXIT

# Never write through an existing symlink: unlink the destination entry first,
# then create the new symlink.
LAUNCHER_PATH="${LOCAL_BIN}/gatekeeper"
if [[ -d "$LAUNCHER_PATH" && ! -L "$LAUNCHER_PATH" ]]; then
  echo "Refusing to replace directory at ${LAUNCHER_PATH}." >&2
  exit 1
fi
rm -f -- "$LAUNCHER_PATH"
ln -s -- "${REPO_DIR}/scripts/gatekeeper" "$LAUNCHER_PATH"

# Generate a PNG application icon from the same painter used by the tray icon.
# Render into a temporary file in the destination directory, then atomically
# replace the destination with mv. If rendering is unavailable, fall back to
# the bundled icon asset (also installed through a temporary file).
icon_ok=0
ICON_TMP="$(mktemp "${ICON_DIR}/.gatekeeper-icon.XXXXXX")"
if (
  cd /
  PYTHONPATH="${REPO_DIR}" QT_QPA_PLATFORM=offscreen \
    /usr/bin/python3 -P - "$ICON_TMP" <<'PY'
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
if [[ "$icon_ok" -eq 1 ]]; then
  chmod 0644 "$ICON_TMP"
  mv -fT -- "$ICON_TMP" "$ICON_PATH"
  ICON_TMP=""
else
  echo "Icon rendering failed; installing bundled icon." >&2
  rm -f -- "$ICON_TMP"
  ICON_TMP="$(mktemp "${ICON_DIR}/.gatekeeper-icon.XXXXXX")"
  install -m 0644 "${REPO_DIR}/assets/gatekeeper.png" "$ICON_TMP"
  mv -fT -- "$ICON_TMP" "$ICON_PATH"
  ICON_TMP=""
fi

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
Categories=System;Security;Monitor;Network;
Keywords=firewall;network;permissions;opensnitch;security;
StartupNotify=true
StartupWMClass=Gatekeeper
X-GNOME-UsesNotifications=true
EOF
chmod 0644 "$APPS_TMP"
mv -fT -- "$APPS_TMP" "${APPS_DIR}/gatekeeper.desktop"
APPS_TMP=""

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
Categories=System;Security;Monitor;Network;
StartupNotify=true
StartupWMClass=Gatekeeper
X-GNOME-UsesNotifications=true
EOF
chmod 0755 "$DESKTOP_TMP"
mv -fT -- "$DESKTOP_TMP" "${DESKTOP_DIR}/Gatekeeper.desktop"
DESKTOP_TMP=""

echo "Installed: ${LAUNCHER_PATH}"
echo "Installed: ${APPS_DIR}/gatekeeper.desktop"
echo "Installed: ${DESKTOP_DIR}/Gatekeeper.desktop"
