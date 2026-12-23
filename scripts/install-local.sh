#!/usr/bin/env bash
# Install user-level launcher, application menu entry and desktop shortcut.
# Does not touch opensnitchd, firewall rules, or the stock OpenSnitch UI.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCAL_BIN="${HOME}/.local/bin"
APPS_DIR="${HOME}/.local/share/applications"
ICON_DIR="${HOME}/.local/share/icons/hicolor/256x256/apps"
mkdir -p "$LOCAL_BIN" "$APPS_DIR" "$ICON_DIR" "${HOME}/Desktop"

ln -sf "${REPO_DIR}/scripts/gatekeeper" "${LOCAL_BIN}/gatekeeper"

# Generate a PNG application icon from the same painter used by the tray icon.
PYTHONPATH="${REPO_DIR}" QT_QPA_PLATFORM=offscreen /usr/bin/python3 - <<'PY' || true
from PyQt5.QtWidgets import QApplication
from gatekeeper.gui import icons
import os
app = QApplication([])
path = os.path.join(os.path.expanduser("~"), ".local", "share", "icons", "hicolor", "256x256", "apps", "gatekeeper.png")
os.makedirs(os.path.dirname(path), exist_ok=True)
pix = icons.shield_pixmap("protected", 256)
if not pix.isNull():
    pix.save(path, "PNG")
    os.chmod(path, 0o644)
PY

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
EOF
chmod 0644 "${APPS_DIR}/gatekeeper.desktop"

# Desktop shortcut launches the visible window.
cat > "${HOME}/Desktop/Gatekeeper.desktop" <<EOF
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
EOF
chmod 0755 "${HOME}/Desktop/Gatekeeper.desktop"

echo "Installed: ${LOCAL_BIN}/gatekeeper"
echo "Installed: ${APPS_DIR}/gatekeeper.desktop"
echo "Installed: ${HOME}/Desktop/Gatekeeper.desktop"
