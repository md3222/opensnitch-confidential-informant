#!/usr/bin/env bash
# Install user-level launcher, application menu entry and desktop shortcut.
# Does not touch opensnitchd, firewall rules, or the stock OpenSnitch UI.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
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

ln -sf "${REPO_DIR}/scripts/gatekeeper" "${LOCAL_BIN}/gatekeeper"

# Generate a PNG application icon from the same painter used by the tray icon.
# If rendering is unavailable, fall back to the bundled icon asset.
icon_ok=0
if PYTHONPATH="${REPO_DIR}" QT_QPA_PLATFORM=offscreen /usr/bin/python3 - "$ICON_PATH" <<'PY'
import os
import sys
from PyQt5.QtWidgets import QApplication
from gatekeeper.gui import icons

path = sys.argv[1]
app = QApplication([])
pix = icons.shield_pixmap("protected", 256)
if pix.isNull():
    sys.exit(1)
os.makedirs(os.path.dirname(path), exist_ok=True)
if not pix.save(path, "PNG"):
    sys.exit(1)
os.chmod(path, 0o644)
PY
then
  icon_ok=1
fi
if [[ "$icon_ok" -ne 1 || ! -s "$ICON_PATH" ]]; then
  echo "Icon rendering failed; installing bundled icon." >&2
  rm -f "$ICON_PATH"
  install -m 0644 "${REPO_DIR}/assets/gatekeeper.png" "$ICON_PATH"
fi
chmod 0644 "$ICON_PATH"

cat > "${APPS_DIR}/gatekeeper.desktop" <<EOF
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
chmod 0644 "${APPS_DIR}/gatekeeper.desktop"

# Desktop shortcut launches the visible window.
cat > "${DESKTOP_DIR}/Gatekeeper.desktop" <<EOF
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
chmod 0755 "${DESKTOP_DIR}/Gatekeeper.desktop"

echo "Installed: ${LOCAL_BIN}/gatekeeper"
echo "Installed: ${APPS_DIR}/gatekeeper.desktop"
echo "Installed: ${DESKTOP_DIR}/Gatekeeper.desktop"
