"""Main Gatekeeper window, tray integration and indicators."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import threading
import time

from PyQt5 import QtCore, QtGui, QtWidgets
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import QApplication

from .. import netcommon
from ..blocklog import REASON_RULE
from ..proto_bridge import DURATION_ONCE
from . import favicons, icons, theme
from .appinfo import app_info
from .controller import GatekeeperController, group_pending
from .pages import ActivityPage, AppsPage, NetworkPage, PermissionsPage, SettingsPage
from .widgets import (
    AdvancedDialog,
    ToastBar,
    WelcomeDialog,
    unanswered_outcome_text,
)

LOG = logging.getLogger("gatekeeper.ui")
_SUMMARY_NOTIFICATION_KEY = ("__summary__",)
# Tray fallback notifications cannot be closed or replaced reliably across
# desktops, so their text must never contain destinations that the privacy mask
# could later hide.
_TRAY_FALLBACK_TITLE = "Gatekeeper — decision waiting"
_TRAY_FALLBACK_BODY = (
    "A connection is waiting for your answer. Open Gatekeeper to review and decide."
)

TIMED_BYPASS_MINUTES = 15
_BYPASS_RETRY_SECONDS = 15.0
# Debian/MX and upstream packages use opensnitch.service; some setups name the
# unit after the daemon binary instead.
_SERVICE_UNITS = ("opensnitch", "opensnitchd")


def _bypass_clock() -> float:
    """Monotonic seconds that keep counting while the computer sleeps."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError):
        return time.monotonic()


def opensnitch_service_unit() -> str:
    """Return the installed OpenSnitch systemd unit name."""
    for unit in _SERVICE_UNITS:
        try:
            res = subprocess.run(
                ["systemctl", "show", "-p", "LoadState", "--value", f"{unit}.service"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=3,
            )
        except (OSError, subprocess.SubprocessError):
            break
        if res.stdout.strip() == "loaded":
            return unit
    return _SERVICE_UNITS[0]


class MainWindow(QtWidgets.QMainWindow):
    notification_activated = pyqtSignal(object)
    notification_spawn_failed = pyqtSignal(object, object, object)
    notification_closed = pyqtSignal(object, object, object)
    favicons_loaded = pyqtSignal()

    def __init__(
        self,
        controller: GatekeeperController,
        app: QApplication,
        socket_uri: str,
        parent=None,
    ):
        super().__init__(parent)
        self.controller = controller
        self.app = app
        self.socket_uri = socket_uri
        self.settings = controller.settings
        self._force_quit = False
        self._handling_palette_change = False
        self._palette_changed_connection = None
        self._theme_changed_connection = None
        self._palette_changed_connected = False
        self._theme_changed_connected = False
        self._favicon_loaded_callback = None
        self._global_signals_cleaned = False
        self._notified_groups: set = set()
        self._pending_groups_count = 0
        self._status = controller.status
        self._active_notifications: dict = {}
        self._notification_lock = threading.Lock()
        self._notification_generations: dict = {}
        self._notification_seq = 0
        self._summary_group_keys: set = set()
        self._notification_signatures: dict = {}
        self._notifications_dirty = False
        self._pending_notification_timer = QtCore.QTimer(self)
        self._pending_notification_timer.setSingleShot(True)
        self._pending_notification_timer.setInterval(250)
        self._pending_notification_timer.timeout.connect(
            self._flush_pending_notifications
        )
        self._mask_state = bool(controller.mask)
        self._bypass_in_flight = False
        # Timed bypass: _bypass_clock() value at which protection returns.
        self._bypass_deadline: float | None = None
        self._bypass_retry_at = 0.0
        self._bypass_timer = QtCore.QTimer(self)
        self._bypass_timer.setInterval(1000)
        self._bypass_timer.timeout.connect(self._on_bypass_tick)
        # Quiet mode: when it started, and the _bypass_clock() value at which it
        # ends (None while on means "until turned off").
        self._quiet_since: float | None = None
        self._quiet_deadline: float | None = None
        self._quiet_off_actions: list = []
        self._quiet_timer = QtCore.QTimer(self)
        self._quiet_timer.setInterval(1000)
        self._quiet_timer.timeout.connect(self._on_quiet_tick)
        self._seen_expired: set = {
            item.token
            for item in controller.missed
            if getattr(item, "expired", False)
        }
        self._telemetry_active = 0
        self._telemetry_rates = ("—", "—")
        self.setWindowTitle("Gatekeeper")
        self.setWindowIcon(icons.tray_icon(0, controller.protected))
        self.resize(1200, 720)
        self.setMinimumSize(1000, 600)
        try:
            favicons.preload()
        except Exception:
            pass
        self._build_ui()
        self._build_tray()
        self._apply_responsive_header()
        self.controller.status_changed.connect(self._on_status_changed)
        self.controller.pending_changed.connect(self._on_pending_changed)
        self.controller.mask_changed.connect(self._on_mask_changed)
        self.controller.alert_received.connect(self._on_alert)
        if hasattr(self.controller, "auto_state_changed"):
            self.controller.auto_state_changed.connect(self._on_auto_state_changed)
        if hasattr(self.controller, "snapshot_changed"):
            self.controller.snapshot_changed.connect(self._on_snapshot_telemetry)
        self.notification_activated.connect(self._on_notification_activated)
        self.notification_spawn_failed.connect(self._on_notification_spawn_failed)
        self.notification_closed.connect(self._on_notification_closed)
        self._on_status_changed(controller.status)
        self._on_pending_changed(controller.pending, controller.missed)
        self._on_mask_changed(controller.mask)
        self._update_telemetry_labels(getattr(controller, "snapshot", None))
        self._on_auto_state_changed()
        # Connect after the initial UI state is populated so a callback that
        # fires immediately (library already loaded) has fully built pages.
        self.favicons_loaded.connect(self._on_favicons_loaded)
        self._favicon_loaded_callback = self._notify_favicons_loaded
        try:
            favicons.add_loaded_callback(self._favicon_loaded_callback)
        except Exception:
            self._favicon_loaded_callback = None
        try:
            self._palette_changed_connection = self.app.paletteChanged.connect(
                self._on_palette_changed
            )
            self._palette_changed_connected = True
        except Exception:
            self._palette_changed_connection = None
            self._palette_changed_connected = False
        if hasattr(self.app, "themeChanged"):
            try:
                self._theme_changed_connection = self.app.themeChanged.connect(
                    self._on_palette_changed
                )
                self._theme_changed_connected = True
            except Exception:
                self._theme_changed_connection = None
                self._theme_changed_connected = False

    def _disconnect_global_signals(self) -> None:
        """Drop global app/favicon registrations so closed windows can GC.

        Called only on real shutdown/force-quit, never when hiding to tray.
        """
        if getattr(self, "_global_signals_cleaned", False):
            return
        self._global_signals_cleaned = True
        self._handling_palette_change = False
        app = getattr(self, "app", None)
        for attr_name, signal_name, connected_attr in (
            (
                "_palette_changed_connection",
                "paletteChanged",
                "_palette_changed_connected",
            ),
            (
                "_theme_changed_connection",
                "themeChanged",
                "_theme_changed_connected",
            ),
        ):
            connection = getattr(self, attr_name, None)
            was_connected = bool(getattr(self, connected_attr, False))
            setattr(self, attr_name, None)
            setattr(self, connected_attr, False)
            if app is None or not was_connected:
                continue
            try:
                signal = getattr(app, signal_name, None)
                if signal is None:
                    continue
                if connection is not None:
                    signal.disconnect(connection)
                else:
                    signal.disconnect(self._on_palette_changed)
            except Exception:
                LOG.debug(
                    "could not disconnect %s signal", signal_name, exc_info=True
                )
        callback = getattr(self, "_favicon_loaded_callback", None)
        self._favicon_loaded_callback = None
        if callback is not None:
            remove = getattr(favicons, "remove_loaded_callback", None)
            if callable(remove):
                try:
                    remove(callback)
                except Exception:
                    LOG.debug(
                        "could not remove favicon loaded callback", exc_info=True
                    )

    # -- construction ------------------------------------------------------

    def _build_ui(self) -> None:
        central = QtWidgets.QWidget()
        central.setObjectName("AppRoot")
        self.setCentralWidget(central)
        root = QtWidgets.QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Header ----------------------------------------------------------
        header = QtWidgets.QFrame()
        header.setObjectName("Header")
        hl = QtWidgets.QHBoxLayout(header)
        hl.setContentsMargins(12, 6, 12, 6)
        hl.setSpacing(8)
        brand_icon = QtWidgets.QLabel()
        brand_icon.setPixmap(icons.tray_icon(0, True).pixmap(26, 26))
        self.brand_icon = brand_icon
        hl.addWidget(brand_icon)
        brand_col = QtWidgets.QVBoxLayout()
        brand_col.setContentsMargins(0, 0, 0, 0)
        brand_col.setSpacing(0)
        brand = QtWidgets.QLabel("Gatekeeper")
        brand.setObjectName("Brand")
        brand_col.addWidget(brand)
        brand_sub = QtWidgets.QLabel("APP FIREWALL // LIVE")
        brand_sub.setObjectName("BrandSub")
        brand_col.addWidget(brand_sub)
        self.brand_sub = brand_sub
        hl.addLayout(brand_col)

        self.protection_pill = QtWidgets.QPushButton("Protection off")
        self.protection_pill.setObjectName("StatusPillOff")
        self.protection_pill.setCursor(Qt.PointingHandCursor)
        self.protection_pill.setAutoDefault(False)
        hl.addWidget(self.protection_pill)
        self._build_shield_menu()

        self.quiet_btn = QtWidgets.QPushButton("")
        self.quiet_btn.setObjectName("FilterChip")
        self.quiet_btn.setAutoDefault(False)
        self.quiet_btn.setCursor(Qt.PointingHandCursor)
        self.quiet_btn.setToolTip("Quiet mode is on. Click to turn it off.")
        self.quiet_btn.clicked.connect(lambda: self.end_quiet_mode())
        self.quiet_btn.setVisible(False)
        hl.addWidget(self.quiet_btn)
        hl.addStretch(1)

        self.telemetry_label = QtWidgets.QLabel("↑ —  ↓ —")
        self.telemetry_label.setObjectName("TelemetryLabel")
        self.telemetry_label.setAlignment(Qt.AlignCenter)
        self.telemetry_label.setMinimumWidth(122)
        self.telemetry_label.setToolTip(
            "Live upload/download throughput measured by Gatekeeper's local "
            "connection monitor (shown as — when not available)."
        )
        hl.addWidget(self.telemetry_label)

        self.search = QtWidgets.QLineEdit()
        self.search.setObjectName("SearchBox")
        self.search.setPlaceholderText("Search apps, sites, sockets")
        self.search.setClearButtonEnabled(True)
        self.search.setFixedWidth(220)
        self._search_icon_action = self.search.addAction(
            icons.search_icon(self._chrome_color("muted"), 16),
            QtWidgets.QLineEdit.LeadingPosition,
        )
        self.search.textChanged.connect(self._on_search_changed)
        hl.addWidget(self.search)

        self.mask_btn = QtWidgets.QPushButton("Privacy mask: Off")
        self.mask_btn.setObjectName("FilterChip")
        self.mask_btn.setCheckable(True)
        self.mask_btn.setAutoDefault(False)
        self.mask_btn.setToolTip(
            "Privacy mask hides websites, addresses, owners and history labels. "
            "Decisions still work and permissions never change."
        )
        self.mask_btn.setCursor(Qt.PointingHandCursor)
        self.mask_btn.clicked.connect(self._on_mask_button_clicked)
        hl.addWidget(self.mask_btn)

        self.menu_btn = QtWidgets.QToolButton()
        self.menu_btn.setObjectName("MenuButton")
        self.menu_btn.setText("⋮")
        self.menu_btn.setToolTip("Menu")
        self.menu_btn.setFixedWidth(32)
        self.menu_btn.setPopupMode(QtWidgets.QToolButton.InstantPopup)
        menu = QtWidgets.QMenu(self.menu_btn)
        self.action_advanced = menu.addAction("Advanced mode…")
        self.action_advanced.triggered.connect(self._open_advanced)
        self.action_settings = menu.addAction("Settings")
        self.action_settings.triggered.connect(lambda: self._select_page(3))
        self.action_welcome = menu.addAction("Welcome guide")
        self.action_welcome.triggered.connect(lambda: self.show_welcome(force=True))
        menu.addSeparator()
        quit_action = menu.addAction("Quit Gatekeeper")
        quit_action.triggered.connect(self.request_quit)
        self.menu_btn.setMenu(menu)
        hl.addWidget(self.menu_btn)
        root.addWidget(header)
        header_rule = QtWidgets.QFrame()
        header_rule.setObjectName("HeaderRule")
        header_rule.setFixedHeight(2)
        root.addWidget(header_rule)

        # Content (sidebar + pages) --------------------------------------
        content = QtWidgets.QWidget()
        cl = QtWidgets.QHBoxLayout(content)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        sidebar = QtWidgets.QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(190)
        sl = QtWidgets.QVBoxLayout(sidebar)
        sl.setContentsMargins(8, 10, 8, 8)
        sl.setSpacing(3)
        self.nav_group = QtWidgets.QButtonGroup(self)
        self.nav_group.setExclusive(True)
        self.nav_buttons = []
        nav_specs = (
            ("Activity", "activity"),
            ("Network", "network"),
            ("Apps", "apps"),
            ("Permissions", "permissions"),
            ("Settings", "settings"),
        )
        # Page indices stay stable for existing shortcuts/tests; the sidebar
        # places Network right under Activity.
        nav_pages = (0, 4, 1, 2, 3)
        self._nav_specs = nav_specs
        self._nav_pages = nav_pages
        nav_color = self._chrome_color("icon")
        for idx, ((label, icon_name), page_index) in enumerate(
            zip(nav_specs, nav_pages)
        ):
            btn = QtWidgets.QPushButton(label)
            btn.setObjectName("NavButton")
            btn.setCheckable(True)
            btn.setAutoDefault(False)
            btn.setCursor(Qt.PointingHandCursor)
            btn.setIcon(icons.nav_icon(icon_name, nav_color, 16))
            btn.setIconSize(QtCore.QSize(16, 16))
            btn.clicked.connect(
                lambda _checked=False, i=page_index: self._select_page(i)
            )
            self.nav_group.addButton(btn, page_index)
            self.nav_buttons.append(btn)
            sl.addWidget(btn)
        sl.addStretch(1)
        status_card = QtWidgets.QFrame()
        status_card.setObjectName("SidebarStatus")
        status_layout = QtWidgets.QHBoxLayout(status_card)
        status_layout.setContentsMargins(8, 6, 6, 6)
        status_layout.setSpacing(6)
        self.sidebar_dot = QtWidgets.QLabel()
        self.sidebar_dot.setFixedSize(12, 12)
        status_layout.addWidget(self.sidebar_dot, 0, Qt.AlignTop)
        status_text = QtWidgets.QVBoxLayout()
        status_text.setSpacing(1)
        self.sidebar_status = QtWidgets.QLabel("Protection off")
        self.sidebar_status.setObjectName("MutedLabel")
        self.sidebar_status.setWordWrap(True)
        status_text.addWidget(self.sidebar_status)
        self.sidebar_daemon = QtWidgets.QLabel("OpenSnitch not connected")
        self.sidebar_daemon.setObjectName("SidebarDaemon")
        self.sidebar_daemon.setWordWrap(True)
        status_text.addWidget(self.sidebar_daemon)
        self.sidebar_telemetry = QtWidgets.QLabel("0 links · 0 waiting")
        self.sidebar_telemetry.setObjectName("SidebarTelemetry")
        self.sidebar_telemetry.setWordWrap(True)
        status_text.addWidget(self.sidebar_telemetry)
        status_layout.addLayout(status_text, 1)
        sl.addWidget(status_card)
        cl.addWidget(sidebar)

        self.stack = QtWidgets.QStackedWidget()
        self.toast = ToastBar()
        toast_cb = self.show_toast
        self.activity_page = ActivityPage(self.controller, toast_cb)
        self.apps_page = AppsPage(self.controller, toast_cb)
        self.permissions_page = PermissionsPage(self.controller, toast_cb)
        self.settings_page = SettingsPage(self.controller, toast_cb)
        self.network_page = NetworkPage(self.controller, toast_cb)
        self.pages = [
            self.activity_page,
            self.apps_page,
            self.permissions_page,
            self.settings_page,
            self.network_page,
        ]
        for page in self.pages:
            self.stack.addWidget(page)
        cl.addWidget(self.stack, 1)
        root.addWidget(content, 1)
        root.addWidget(self.toast)

        # Wire page signals ----------------------------------------------
        self.activity_page.restart_protection_requested.connect(self.restart_protection)
        self.activity_page.protection_details_requested.connect(self._show_protection_details)
        self.activity_page.show_permission_requested.connect(self._show_permission)
        self.activity_page.allow_app_requested.connect(
            lambda path: self.apps_page._on_master_requested(path, "allowed")
        )
        self.settings_page.restart_protection_requested.connect(self.restart_protection)
        self.settings_page.details_requested.connect(self._show_protection_details)
        self.settings_page.show_welcome_requested.connect(lambda: self.show_welcome(force=True))
        self.settings_page.toggle_protection_requested.connect(
            lambda protected_now: self._set_bypass(bool(protected_now))
        )
        self.settings_page.theme_changed.connect(self._on_theme_changed)

        self._select_page(0, focus=False)

    def _build_shield_menu(self) -> None:
        """One button for everything that changes protection."""
        menu = QtWidgets.QMenu(self.protection_pill)
        menu.setToolTipsVisible(True)
        self.timed_bypass_action = menu.addAction(
            f"Bypass for {TIMED_BYPASS_MINUTES} minutes"
        )
        self.timed_bypass_action.setToolTip(
            f"Let everything through for {TIMED_BYPASS_MINUTES} minutes, then "
            "turn protection back on automatically."
        )
        self.timed_bypass_action.triggered.connect(self._on_timed_bypass_clicked)
        self.bypass_action = menu.addAction("Bypass until I turn it back on")
        self.bypass_action.setToolTip(
            "Let everything through, including what is waiting now, until you "
            "restore protection. Existing permissions are kept."
        )
        self.bypass_action.triggered.connect(self._on_bypass_clicked)
        self.restart_action = menu.addAction("Restart protection…")
        self.restart_action.triggered.connect(self.restart_protection)
        menu.addSeparator()
        self.quiet_menu = self._add_quiet_menu(menu)
        menu.addSeparator()
        menu.addAction("Protection details").triggered.connect(
            self._show_protection_details
        )
        self.protection_pill.setMenu(menu)

    # -- quiet mode --------------------------------------------------------

    def _add_quiet_menu(self, menu):
        quiet = menu.addMenu("Quiet mode (no popups)")
        quiet.setToolTipsVisible(True)
        for label, minutes in (
            ("For 1 hour", 60),
            ("For 2 hours", 120),
            ("Until I turn it off", None),
        ):
            action = quiet.addAction(label)
            action.setToolTip(
                "Hides popups. Requests you don't answer in about 2 minutes, and "
                "new apps that connect meanwhile, get OpenSnitch's default action."
            )
            action.triggered.connect(
                lambda _checked=False, m=minutes: self.start_quiet_mode(m)
            )
        quiet.addSeparator()
        off = quiet.addAction("Turn off quiet mode")
        off.triggered.connect(lambda: self.end_quiet_mode())
        self._quiet_off_actions.append(off)
        off.setEnabled(False)
        return quiet

    def is_quiet(self) -> bool:
        return self._quiet_since is not None

    def start_quiet_mode(self, minutes: float | None) -> None:
        """Hold popups. Not saved: a restart always turns popups back on."""
        if self._quiet_since is None:
            self._quiet_since = time.time()
        self._quiet_deadline = (
            None if minutes is None else _bypass_clock() + minutes * 60.0
        )
        self._quiet_timer.start()
        self._close_all_notifications()
        self._sync_quiet_controls()
        outcome = unanswered_outcome_text(self.controller)
        self.show_toast(
            f"Quiet mode is on. Anything new that you don't answer is {outcome}.",
            None,
            8000,
        )

    def end_quiet_mode(self) -> None:
        if self._quiet_since is None:
            return
        since, self._quiet_since = self._quiet_since, None
        self._quiet_deadline = None
        self._quiet_timer.stop()
        self._sync_quiet_controls()
        count = sum(
            1
            for entry in self.controller.block_history()
            if entry.last_at >= since and entry.reason != REASON_RULE
        )
        text = "Quiet mode is off."
        if count:
            things = "1 app or site was" if count == 1 else f"{count} apps or sites were"
            text += f" {things} blocked without your answer. See What got blocked."
        self.show_toast(text, None, 10000)
        if count and not self.isVisible() and self.tray.isVisible():
            self.tray.showMessage(
                "Gatekeeper", text, QtWidgets.QSystemTrayIcon.Information, 10000
            )
        # Anything still waiting may notify now.
        self._flush_pending_notifications()

    def _on_quiet_tick(self) -> None:
        if (
            self._quiet_deadline is not None
            and _bypass_clock() >= self._quiet_deadline
        ):
            self.end_quiet_mode()
        else:
            self._sync_quiet_controls()

    def _sync_quiet_controls(self) -> None:
        text = "Quiet"
        if self._quiet_deadline is not None:
            left = max(0, int(self._quiet_deadline - _bypass_clock())) // 60 + 1
            text = f"Quiet · {left // 60}:{left % 60:02d}"
        self.quiet_btn.setText(text)
        self.quiet_btn.setVisible(self.is_quiet())
        for action in self._quiet_off_actions:
            action.setEnabled(self.is_quiet())
        self._refresh_tray_and_title()

    def _chrome_color(self, role: str = "icon") -> QtGui.QColor:
        try:
            info = theme.chrome()
            fallback = {
                "icon": "#c8d2e0",
                "muted": "#8a96a8",
                "accent": "#22d3ee",
            }.get(role, "#c8d2e0")
            color = QtGui.QColor(str(info.get(role) or fallback))
            if color.isValid():
                return color
        except Exception:
            pass
        return QtGui.QColor("#8a96a8")

    def _refresh_chrome_icons(self) -> None:
        """Re-colour custom-painted icons after a theme change."""
        try:
            nav_color = self._chrome_color("icon")
            for btn, (_label, icon_name) in zip(self.nav_buttons, self._nav_specs):
                btn.setIcon(icons.nav_icon(icon_name, nav_color, 16))
        except Exception:
            pass
        try:
            action = getattr(self, "_search_icon_action", None)
            if action is not None:
                action.setIcon(icons.search_icon(self._chrome_color("muted"), 16))
        except Exception:
            pass
        try:
            brand = getattr(self, "brand_icon", None)
            if brand is not None:
                brand.setPixmap(icons.tray_icon(0, True).pixmap(26, 26))
        except Exception:
            pass
        try:
            self._last_dot_color = None
        except Exception:
            pass

    @staticmethod
    def _call_first(obj, names, *args):
        """Call the first available refresh method defensively."""
        if obj is None:
            return False
        for name in names:
            fn = getattr(obj, name, None)
            if callable(fn):
                try:
                    fn(*args)
                    return True
                except Exception:
                    LOG.debug("refresh method %s failed", name, exc_info=True)
        return False

    def _refresh_theme_views(self, favicons_loaded: bool = False) -> None:
        """Re-render painted badges and drawers for theme/favicon changes.

        Theme changes invoke each page's ``refresh_theme()`` hook; favicon scan
        completion invokes ``refresh_favicons()``.  Legacy private rebuild
        methods remain as defensive fallbacks for older page objects/tests.
        """
        activity = getattr(self, "activity_page", None)
        if activity is not None:
            if favicons_loaded:
                called = self._call_first(activity, ("refresh_favicons",))
                if not called:
                    called = self._call_first(activity, ("refresh_theme",))
            else:
                called = self._call_first(
                    activity, ("refresh_theme", "refresh_favicons")
                )
            if not called:
                try:
                    activity._rebuild_pending()
                except Exception:
                    pass
                try:
                    activity._rebuild_connections(force_inspector=True)
                except Exception:
                    pass
        apps = getattr(self, "apps_page", None)
        if apps is not None:
            if favicons_loaded:
                called = self._call_first(apps, ("refresh_favicons",))
                if not called:
                    called = self._call_first(apps, ("refresh_theme",))
            else:
                called = self._call_first(
                    apps, ("refresh_theme", "refresh_favicons")
                )
            if not called:
                try:
                    apps._refresh_apps(force_render=True)
                except Exception:
                    pass
                try:
                    apps._refresh_open_drawer(force=True)
                except Exception:
                    pass
            drawer = getattr(apps, "drawer", None)
            if favicons_loaded:
                self._call_first(
                    drawer, ("refresh_favicons", "refresh_theme", "refresh")
                )
            else:
                self._call_first(drawer, ("refresh_theme", "refresh"))
        network = getattr(self, "network_page", None)
        if network is not None:
            if favicons_loaded:
                called = self._call_first(network, ("refresh_favicons",))
                if not called:
                    called = self._call_first(network, ("refresh_theme",))
            else:
                called = self._call_first(
                    network, ("refresh_theme", "refresh_favicons")
                )
            if not called:
                try:
                    if hasattr(network, "_detail_sig"):
                        network._detail_sig = None
                except Exception:
                    pass
                try:
                    network._update_view()
                except Exception:
                    pass
            detail = getattr(network, "detail", None)
            if favicons_loaded:
                self._call_first(
                    detail, ("refresh_favicons", "refresh_theme", "refresh")
                )
            else:
                self._call_first(detail, ("refresh_theme", "refresh"))
        permissions = getattr(self, "permissions_page", None)
        if permissions is not None:
            if favicons_loaded:
                called = self._call_first(permissions, ("refresh_favicons",))
                if not called:
                    called = self._call_first(permissions, ("refresh_theme",))
            else:
                called = self._call_first(
                    permissions, ("refresh_theme", "refresh_favicons")
                )
            if not called:
                try:
                    permissions._rebuild()
                except Exception:
                    pass

    def _refresh_theme_previews(self, theme_id: str | None = None) -> None:
        settings_page = getattr(self, "settings_page", None)
        if settings_page is None:
            return
        if theme_id is not None:
            fn = getattr(settings_page, "set_theme", None)
            if callable(fn):
                try:
                    fn(theme_id)
                except Exception:
                    pass
        self._call_first(
            settings_page,
            (
                "refresh_theme_previews",
                "_refresh_theme_previews",
                "refresh_theme_tiles",
                "refresh",
            ),
        )

    def _on_theme_changed(self, theme_id: str) -> None:
        theme_id = theme.normalize_theme(theme_id)
        try:
            theme.apply_theme(self.app, theme_id)
        except Exception:
            LOG.exception("theme apply failed")
        try:
            clear = getattr(theme, "clear_preview_cache", None)
            if callable(clear):
                clear()
        except Exception:
            pass
        self._refresh_chrome_icons()
        self._refresh_theme_previews(theme_id)
        self._refresh_theme_views()
        try:
            self._on_status_changed(self._status)
        except Exception:
            pass
        try:
            self.update()
            central = self.centralWidget()
            if central is not None:
                central.update()
        except Exception:
            pass

    def _on_palette_changed(self, *_args) -> None:
        """Keep custom-painted chrome/icons in sync with auto palette changes."""
        if getattr(self, "_global_signals_cleaned", False):
            return
        if getattr(self, "_handling_palette_change", False):
            return
        if getattr(self.app, "_gatekeeper_applying_theme", False):
            return
        self._handling_palette_change = True
        try:
            try:
                if theme.active_theme() == theme.THEME_AUTO:
                    theme.apply_theme(self.app, theme.THEME_AUTO)
            except Exception:
                LOG.debug("palette theme reapply failed", exc_info=True)
            try:
                clear = getattr(theme, "clear_preview_cache", None)
                if callable(clear):
                    clear()
            except Exception:
                pass
            try:
                self._refresh_theme_previews()
            except Exception:
                LOG.debug("palette preview refresh failed", exc_info=True)
            try:
                self._refresh_chrome_icons()
            except Exception:
                pass
            try:
                self._refresh_theme_views()
            except Exception:
                pass
            try:
                self._on_status_changed(self._status)
            except Exception:
                pass
            try:
                self.update()
                central = self.centralWidget()
                if central is not None:
                    central.update()
            except Exception:
                pass
        finally:
            self._handling_palette_change = False

    def _notify_favicons_loaded(self) -> None:
        if getattr(self, "_global_signals_cleaned", False):
            return
        try:
            self.favicons_loaded.emit()
        except RuntimeError:
            pass

    def _on_favicons_loaded(self) -> None:
        """Repaint views after the background favicon scan finishes."""
        if getattr(self, "_global_signals_cleaned", False):
            return
        self._refresh_theme_views(favicons_loaded=True)
        try:
            self.update()
        except Exception:
            pass

    # -- live telemetry ----------------------------------------------------

    def _on_snapshot_telemetry(self, snap) -> None:
        self._update_telemetry_labels(snap)

    @staticmethod
    def _compact_rate(text: str) -> str:
        """Shorten '10.00 kb/s' to '10.0kb/s' for the header telemetry chip."""
        raw = str(text or "").strip()
        bits = raw.split()
        if len(bits) != 2:
            return raw
        number, unit = bits
        try:
            value = float(number)
        except Exception:
            return raw
        short_unit = unit.replace("/s", "") + "/s"
        if short_unit == "b/s":
            return f"{value:.0f}{short_unit}"
        if abs(value) >= 10:
            return f"{value:.1f}{short_unit}"
        return f"{value:.2f}{short_unit}"

    def _update_telemetry_labels(self, snap=None) -> None:
        if snap is not None:
            try:
                connections = list(getattr(snap, "connections", []) or [])
                self._telemetry_active = sum(
                    1 for v in connections if not getattr(v, "is_listening", False)
                )
            except Exception:
                self._telemetry_active = 0
            try:
                up = netcommon.fmt_rate(float(getattr(snap, "tx_bps", 0.0) or 0.0))
                down = netcommon.fmt_rate(float(getattr(snap, "rx_bps", 0.0) or 0.0))
                self._telemetry_rates = (str(up), str(down))
            except Exception:
                self._telemetry_rates = ("—", "—")
        up, down = self._telemetry_rates
        rate_text = f"↑ {self._compact_rate(up)}  ↓ {self._compact_rate(down)}"
        try:
            if hasattr(self, "telemetry_label") and self.telemetry_label.text() != rate_text:
                self.telemetry_label.setText(rate_text)
            if hasattr(self, "telemetry_label"):
                self.telemetry_label.setToolTip(
                    f"Live upload {up} · download {down} (measured locally by "
                    "Gatekeeper's connection monitor)."
                )
        except Exception:
            pass
        pending = 0
        try:
            groups_fn = getattr(self.controller, "pending_groups", None)
            if callable(groups_fn):
                pending = len(groups_fn())
            else:
                pending = len(list(getattr(self.controller, "pending", []) or []))
        except Exception:
            pending = 0
        links = max(0, int(self._telemetry_active or 0))
        text = (
            f"{links} {'link' if links == 1 else 'links'} · "
            f"{pending} waiting"
        )
        try:
            auto_conf = getattr(self.controller, "auto_config", None)
            if bool(getattr(auto_conf, "enabled", False)):
                text += " · auto"
        except Exception:
            pass
        try:
            if (
                hasattr(self, "sidebar_telemetry")
                and self.sidebar_telemetry.text() != text
            ):
                self.sidebar_telemetry.setText(text)
        except Exception:
            pass
        try:
            self._pending_groups_count_hint = pending
        except Exception:
            pass

    def _on_auto_state_changed(self, state=None) -> None:
        if not isinstance(state, dict):
            fn = getattr(self.controller, "auto_state", None)
            try:
                state = fn() if callable(fn) else {}
            except Exception:
                state = {}
        config = (
            state.get("config") if isinstance(state, dict) else None
        ) or getattr(self.controller, "auto_config", None)
        enabled = bool(getattr(config, "enabled", False))
        self._auto_enabled = enabled
        if hasattr(self, "brand_sub"):
            label = (
                "APP FIREWALL // AUTO-ALLOW" if enabled else "APP FIREWALL // LIVE"
            )
            if self.brand_sub.text() != label:
                self.brand_sub.setText(label)
            if enabled:
                classes = []
                if bool(getattr(config, "allow_loopback", False)):
                    classes.append("loopback")
                if bool(getattr(config, "allow_standard_processes", False)):
                    classes.append("standard system processes")
                if bool(getattr(config, "learn", False)):
                    classes.append("learning from Allow once")
                joined = ", ".join(classes) if classes else "no classes selected"
                tip = (
                    f"Automatic decisions are ON ({joined}). One-time allows "
                    "only; see Settings → Automatic decisions."
                )
            else:
                tip = (
                    "Every new connection waits for you. Configure automatic "
                    "decisions in Settings."
                )
            if self.brand_sub.toolTip() != tip:
                self.brand_sub.setToolTip(tip)
        try:
            self._update_telemetry_labels()
        except Exception:
            pass

    def _build_tray(self) -> None:
        self.tray = QtWidgets.QSystemTrayIcon(self)
        self.tray.setIcon(icons.tray_icon(0, self.controller.protected))
        self.tray_menu = QtWidgets.QMenu()
        self.tray_status_action = self.tray_menu.addAction("Protection is off")
        self.tray_status_action.setEnabled(False)
        self.tray_bypass_action = self.tray_menu.addAction("Bypass Gatekeeper")
        self.tray_bypass_action.triggered.connect(self._on_bypass_clicked)
        self.tray_timed_bypass_action = self.tray_menu.addAction(
            f"Bypass for {TIMED_BYPASS_MINUTES} minutes"
        )
        self.tray_timed_bypass_action.triggered.connect(self._on_timed_bypass_clicked)
        self._add_quiet_menu(self.tray_menu)
        self.tray_menu.addSeparator()
        open_action = self.tray_menu.addAction("Open Gatekeeper")
        open_action.triggered.connect(lambda: self.open_window(go_activity=True))
        self.tray_decide_action = self.tray_menu.addAction("Decide waiting requests…")
        self.tray_decide_action.triggered.connect(self._open_waiting)
        self.tray_decide_action.setVisible(False)
        self.tray_menu.addSeparator()
        self.tray_quit_action = self.tray_menu.addAction("Quit Gatekeeper")
        self.tray_quit_action.triggered.connect(self.request_quit)
        self.tray.setContextMenu(self.tray_menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.messageClicked.connect(
            lambda: self._on_notification_activated(None)
        )
        self.tray.show()

    # -- navigation / search ----------------------------------------------

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._apply_responsive_header()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._apply_responsive_header()

    def _apply_responsive_header(self) -> None:
        """Keep the single-row header usable at 1024px-wide windows."""
        try:
            width = int(self.width())
        except Exception:
            return
        if hasattr(self, "brand_sub"):
            # isVisible() is False for every child before the window is shown,
            # so set visibility unconditionally instead of comparing it.
            self.brand_sub.setVisible(width >= 1190)
        if hasattr(self, "telemetry_label"):
            self.telemetry_label.setVisible(width >= 1200)
        if hasattr(self, "search"):
            want_search = 220 if width >= 1080 else 182
            if width < 1080 and getattr(self, "_bypass_deadline", None) is not None:
                want_search = 160  # make room for the countdown
            if self.search.width() != want_search or self.search.maximumWidth() != want_search:
                self.search.setFixedWidth(want_search)

    def _select_page(self, index: int, focus: bool = True) -> None:
        index = max(0, min(len(self.pages) - 1, index))
        self.stack.setCurrentIndex(index)
        for btn, page_index in zip(self.nav_buttons, self._nav_pages):
            btn.setChecked(page_index == index)
        if index == 0:
            try:
                self.activity_page._update_auto_box()
            except Exception:
                pass
        elif index == 3:
            try:
                self.settings_page._sync_auto_ui()
            except Exception:
                pass
        elif index == 4:
            try:
                self.network_page.refresh_now()
            except Exception:
                pass
        if focus:
            self.pages[index].setFocus()

    def _open_waiting(self) -> None:
        self.open_window(go_activity=True)
        if self.controller.pending_groups():
            self.activity_page.open_decision_dialog()

    def _show_permission(self, rule_name: str) -> None:
        self.search.clear()
        self._select_page(2)
        QtCore.QTimer.singleShot(
            0, lambda: self.permissions_page.reveal(rule_name)
        )

    def _on_search_changed(self, text: str) -> None:
        for page in (
            self.activity_page,
            self.network_page,
            self.apps_page,
            self.permissions_page,
        ):
            page.set_search(text)

    # -- toast -------------------------------------------------------------

    def show_toast(self, text: str, undo_callback=None, duration_ms: int = 10000) -> None:
        self.toast.show_message(text, undo_callback=undo_callback, duration_ms=duration_ms)

    def _is_masked(self) -> bool:
        """Whether the privacy mask is active (controller or UI state)."""
        try:
            if bool(getattr(self, "_mask_state", False)):
                return True
            return bool(getattr(self.controller, "mask", False))
        except Exception:
            return bool(getattr(self, "_mask_state", False))

    def _on_alert(self, payload: object, kind: str) -> None:
        if self._is_masked():
            self.show_toast(
                "Alert from the protection service (details hidden by privacy mask)",
                None,
                7000,
            )
            return
        try:
            alert = payload.get("alert") if isinstance(payload, dict) else None
            text = str(getattr(alert, "text", "") or "Alert from OpenSnitch")
        except Exception:
            text = "Alert from OpenSnitch"
        self.show_toast(text, None, 7000)

    # -- mask --------------------------------------------------------------

    def _on_mask_changed(self, mask: bool) -> None:
        mask = bool(mask)
        changed = mask != self._mask_state
        self._mask_state = mask
        self.mask_btn.blockSignals(True)
        self.mask_btn.setChecked(mask)
        self.mask_btn.setText("Privacy mask: On" if mask else "Privacy mask: Off")
        self.mask_btn.blockSignals(False)
        if changed:
            # Notification bodies and toasts can include destinations unless
            # the mask is on. Hide the live toast, close old notifications and
            # re-issue them with the new wording.
            toast = getattr(self, "toast", None)
            if toast is not None:
                try:
                    toast.hide()
                except Exception:
                    pass
            self._close_all_notifications()
            if self.controller.pending_groups():
                self._on_pending_changed(
                    self.controller.pending, self.controller.missed
                )
        try:
            self._on_status_changed(self._status)
        except Exception:
            LOG.debug("status refresh after mask change failed", exc_info=True)

    def _on_mask_button_clicked(self) -> None:
        self.controller.set_mask(self.mask_btn.isChecked())

    # -- status / protection ----------------------------------------------

    def _protection_state(self) -> str:
        connected = bool(self._status.get("connected"))
        fw = bool(self._status.get("firewall_running"))
        if connected and fw:
            return "protected"
        if connected:
            return "bypassed"
        return "disconnected"

    def _sync_bypass_controls(self) -> None:
        connected = bool(self._status.get("connected"))
        enabled = bool(connected and not self._bypass_in_flight)
        if hasattr(self, "bypass_action"):
            self.bypass_action.setEnabled(enabled)
            self.restart_action.setVisible(not connected)
        if hasattr(self, "tray_bypass_action"):
            self.tray_bypass_action.setEnabled(enabled)
        # A timed bypass only makes sense while protection is on.
        can_time = self._protection_state() == "protected"
        if hasattr(self, "timed_bypass_action"):
            self.timed_bypass_action.setVisible(can_time)
            self.timed_bypass_action.setEnabled(enabled and can_time)
            self._apply_responsive_header()
        if hasattr(self, "tray_timed_bypass_action"):
            self.tray_timed_bypass_action.setVisible(can_time)
            self.tray_timed_bypass_action.setEnabled(enabled and can_time)
        settings_page = getattr(self, "settings_page", None)
        toggle_btn = getattr(settings_page, "toggle_btn", None)
        if toggle_btn is not None:
            # Settings' toggle becomes "Restore protection" when disconnected
            # and restarts opensnitchd; keep it usable in that state and only
            # lock it while a bypass transition is in flight.
            toggle_btn.setEnabled(not self._bypass_in_flight)

    def _apply_local_interception_state(self, enabled: bool) -> None:
        """Reflect an acknowledged interception change immediately."""
        self._status = dict(self._status)
        self._status["firewall_running"] = bool(enabled)
        self._status["protected"] = bool(
            self._status.get("connected") and enabled
        )

    def _on_status_changed(self, status: dict) -> None:
        self._status = dict(status)
        state = self._protection_state()
        if state == "protected":
            # Protection came back by any route: a running timer is done.
            self._clear_timed_bypass()
        if state == "protected":
            text = "Protection on"
            obj = "StatusPillOn"
            tip = "Protection is on. Click for bypass and quiet mode."
            sidebar_text = ""
            sidebar_obj = "MutedLabel"
        elif state == "bypassed":
            text = self._bypass_pill_text()
            obj = "StatusPillWarn"
            tip = (
                "OpenSnitch is connected but interception is paused (Gatekeeper "
                "is bypassed). Click for the button that restores it."
            )
            sidebar_text = "Bypassed — not checking apps"
            sidebar_obj = "StatusPillWarn"
        else:
            text = "Protection off"
            obj = "StatusPillOff"
            tip = "Not connected to OpenSnitch's protection service. Click for details."
            sidebar_text = "Protection off — not connected"
            sidebar_obj = "DangerLabel"
        if self.protection_pill.text() != text:
            self.protection_pill.setText(text)
        if self.protection_pill.objectName() != obj:
            self.protection_pill.setObjectName(obj)
            self.protection_pill.style().unpolish(self.protection_pill)
            self.protection_pill.style().polish(self.protection_pill)
        if self.protection_pill.toolTip() != tip:
            self.protection_pill.setToolTip(tip)
        self.bypass_action.setText(
            "Restore protection"
            if state == "bypassed"
            else "Bypass until I turn it back on"
        )
        # The button above already says it is on; only warn here.
        self.sidebar_status.setVisible(bool(sidebar_text))
        if self.sidebar_status.text() != sidebar_text:
            self.sidebar_status.setText(sidebar_text)
        if self.sidebar_status.objectName() != sidebar_obj:
            self.sidebar_status.setObjectName(sidebar_obj)
            self.sidebar_status.style().unpolish(self.sidebar_status)
            self.sidebar_status.style().polish(self.sidebar_status)
        masked = self._is_masked()
        version = ""
        if not masked:
            version_getter = getattr(self.controller, "daemon_version", None)
            try:
                version = (
                    str(version_getter() or "").strip()
                    if callable(version_getter)
                    else ""
                )
            except Exception:
                version = ""
        if state == "protected":
            dot_color = "green"
            if masked:
                daemon_text = "OpenSnitch connected · Hidden details"
            else:
                daemon_text = (
                    f"OpenSnitch {version}".strip()
                    if version
                    else "OpenSnitch connected"
                )
        elif state == "bypassed":
            dot_color = "amber"
            if masked:
                daemon_text = "OpenSnitch connected · paused · Hidden details"
            else:
                daemon_text = (
                    f"OpenSnitch {version} · paused"
                    if version
                    else "OpenSnitch connected · paused"
                )
        else:
            dot_color = "gray"
            daemon_text = "Not connected"
        if hasattr(self, "sidebar_dot"):
            if getattr(self, "_last_dot_color", None) != dot_color:
                pix = icons.status_dot_pixmap(dot_color, 10)
                if pix is not None and not pix.isNull():
                    self.sidebar_dot.setPixmap(pix)
                self._last_dot_color = dot_color
        if hasattr(self, "sidebar_daemon") and self.sidebar_daemon.text() != daemon_text:
            self.sidebar_daemon.setText(daemon_text)
        self._sync_bypass_controls()
        self._refresh_tray_and_title()

    def _on_bypass_clicked(self) -> None:
        if self._bypass_in_flight:
            return
        connected = bool(self._status.get("connected"))
        fw = bool(self._status.get("firewall_running"))
        if connected and fw:
            self._set_bypass(True)
        elif connected and not fw:
            self._set_bypass(False)
        else:
            self._on_status_changed(self._status)
            self.restart_protection()

    # -- timed bypass ------------------------------------------------------

    def _on_timed_bypass_clicked(self) -> None:
        if not self._bypass_in_flight and self._protection_state() == "protected":
            self._set_bypass(True, minutes=TIMED_BYPASS_MINUTES)

    def _bypass_pill_text(self) -> str:
        if self._bypass_deadline is None:
            return "Bypassed — not checking"
        left = max(0, int(self._bypass_deadline - _bypass_clock()))
        return f"Bypassed · {left // 60}:{left % 60:02d} left"

    def _start_timed_bypass(self, minutes: float) -> None:
        self._bypass_deadline = _bypass_clock() + float(minutes) * 60.0
        self._bypass_retry_at = 0.0
        self._bypass_timer.start()

    def _clear_timed_bypass(self) -> None:
        self._bypass_deadline = None
        self._bypass_timer.stop()

    def _on_bypass_tick(self) -> None:
        if self._bypass_deadline is None:
            self._bypass_timer.stop()
            return
        if self._protection_state() != "bypassed":
            # Disconnected: keep the deadline and restore after reconnecting.
            return
        self.protection_pill.setText(self._bypass_pill_text())
        now = _bypass_clock()
        if (
            now < self._bypass_deadline
            or now < self._bypass_retry_at
            or self._bypass_in_flight
        ):
            return
        # A failed restore keeps the deadline, so it is retried until it works.
        self._bypass_retry_at = now + _BYPASS_RETRY_SECONDS
        self._set_bypass(False)

    def end_timed_bypass_now(self) -> bool:
        """Restore protection synchronously before exiting a timed bypass.

        Nothing would be left running to end the bypass after Gatekeeper
        exits.  Returns False only if protection could not be restored.
        """
        if self._bypass_deadline is None:
            return True
        try:
            ok = bool(self.controller.service.set_interception(True).ok)
        except Exception:
            LOG.exception("could not end timed bypass")
            ok = False
        if ok:
            self._clear_timed_bypass()
        return ok

    def _begin_bypass_transition(self) -> None:
        self._bypass_in_flight = True
        self._sync_bypass_controls()

    def _end_bypass_transition(self) -> None:
        self._bypass_in_flight = False
        self._sync_bypass_controls()

    @staticmethod
    def _group_connection_count(group) -> int:
        try:
            count = int(getattr(group, "count", 0) or 0)
        except Exception:
            count = 0
        if count:
            return count
        try:
            return len(getattr(group, "tokens", None) or ())
        except Exception:
            return 0

    def _resolve_bypass_tokens(self, tokens):
        """Resolve released tokens once, always preserving learn=False.

        Lightweight controller stand-ins in tests/older integrations may not
        accept ``learn`` or ``ignore_stale``; drop only unsupported keyword
        arguments, preferring to keep ``learn=False`` whenever it is accepted.
        """
        attempts = (
            {"ignore_stale": True, "learn": False},
            {"learn": False},
            {"ignore_stale": True},
            {},
        )
        last_exc = None
        for kwargs in attempts:
            try:
                return self.controller.resolve_pending(
                    tokens, "allow", DURATION_ONCE, scope="app", **kwargs
                )
            except TypeError as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        return None

    def _set_bypass(self, enabled: bool, minutes: float | None = None) -> None:
        """One-step bypass: pause interception first, then release waiting requests.

        With *minutes* protection is restored automatically after that long.
        """
        if self._bypass_in_flight:
            return
        if not enabled:
            if not bool(self._status.get("connected")):
                self.restart_protection()
                return
            if bool(self._status.get("firewall_running")):
                self._on_status_changed(self._status)
                self.show_toast("Protection is already on", None, 4000)
                return

            def restore_done(res):
                try:
                    if res.ok:
                        self._apply_local_interception_state(True)
                    self._on_status_changed(self._status)
                    if res.ok:
                        self.show_toast(
                            "Protection restored — Gatekeeper is checking connections again",
                            None,
                            5000,
                        )
                    else:
                        self.show_toast(
                            f"Couldn't restore protection: {res.error or 'unknown error'}",
                            None,
                            7000,
                        )
                finally:
                    self._end_bypass_transition()

            self._begin_bypass_transition()
            try:
                self.controller.set_interception_async(True, restore_done)
            except Exception as exc:
                self._end_bypass_transition()
                self._on_status_changed(self._status)
                self.show_toast(
                    f"Couldn't restore protection: {exc}", None, 7000
                )
            return
        if not bool(self._status.get("connected")):
            self._on_status_changed(self._status)
            self.show_toast(
                "Gatekeeper is not connected to OpenSnitch's protection service",
                None,
                6000,
            )
            return

        # Only release requests that were already waiting when the user asked
        # for bypass, and only from the node whose interception we are
        # disabling. Requests arriving during the async switch are left alone.
        try:
            primary_peer = self.controller.service.primary_peer()
        except Exception:
            primary_peer = None
        snapshot: dict = {}
        other_peer_groups: set = set()
        for group in self.controller.pending_groups():
            rep = getattr(group, "representative", None)
            peer = getattr(rep, "peer", None) if rep is not None else None
            if primary_peer is not None and peer is not None and peer != primary_peer:
                # Requests from another protection node are not governed by
                # this node's interception switch; leave them untouched and
                # don't report them as newly arrived below.
                other_peer_groups.add(group.group_key)
                continue
            raw_tokens = getattr(group, "tokens", None) or []
            try:
                tokens = tuple(sorted({int(t) for t in raw_tokens}))
            except Exception:
                tokens = ()
            snapshot[group.group_key] = tokens

        def bypass_done(res):
            try:
                if not res.ok:
                    self._on_status_changed(self._status)
                    self.show_toast(
                        f"Couldn't bypass Gatekeeper: {res.error or 'unknown error'}",
                        None,
                        7000,
                    )
                    return
                self._apply_local_interception_state(False)
                if minutes is not None:
                    self._start_timed_bypass(minutes)

                released = 0
                failed = 0
                errors: list[str] = []
                current_groups = {
                    g.group_key: g for g in self.controller.pending_groups()
                }
                for group_key, snapshot_tokens in snapshot.items():
                    current = current_groups.get(group_key)
                    if current is None:
                        continue
                    try:
                        current_tokens = {
                            int(t)
                            for t in (getattr(current, "tokens", None) or [])
                        }
                    except Exception:
                        current_tokens = set()
                    tokens = [t for t in snapshot_tokens if t in current_tokens]
                    if not tokens:
                        continue
                    try:
                        # Compatibility with lightweight controller stand-ins
                        # that don't accept learn= or ignore_stale.  Bypass
                        # never feeds learning: it is a temporary pause, not
                        # an approval.
                        result = self._resolve_bypass_tokens(tokens)
                    except Exception as exc:
                        result = None
                        err = str(exc)
                    else:
                        err = getattr(result, "error", None)
                    if result is not None and getattr(result, "ok", False):
                        released += int(
                            getattr(result, "resolved_tokens", len(tokens))
                        )
                    else:
                        failed += len(tokens)
                        if err:
                            errors.append(str(err))

                # Count requests that arrived during the transition and were
                # deliberately left waiting for an explicit decision.
                new_waiting = 0
                for group in self.controller.pending_groups():
                    if group.group_key in other_peer_groups:
                        continue
                    try:
                        current_tokens = {
                            int(t)
                            for t in (getattr(group, "tokens", None) or [])
                        }
                    except Exception:
                        current_tokens = set()
                    snapshot_tokens = snapshot.get(group.group_key)
                    if snapshot_tokens is None:
                        count = len(current_tokens)
                        if not count:
                            count = self._group_connection_count(group)
                        new_waiting += count
                    else:
                        new_waiting += len(
                            current_tokens - set(snapshot_tokens)
                        )

                msg = "Gatekeeper bypassed — every app can connect without asking"
                if minutes is not None:
                    msg += f" for {minutes:g} minutes"
                if released:
                    msg += (
                        f" ({released} waiting connection"
                        f"{'s' if released != 1 else ''} allowed once)"
                    )
                if failed:
                    detail = errors[0] if errors else "unknown error"
                    msg += (
                        f". {failed} waiting connection"
                        f"{'s' if failed != 1 else ''} could not be allowed once: "
                        f"{detail}"
                    )
                if new_waiting:
                    msg += (
                        f". {new_waiting} new waiting connection"
                        f"{'s' if new_waiting != 1 else ''} arrived during the "
                        "switch and was left for you to decide"
                    )
                self._on_status_changed(self._status)
                self.show_toast(
                    msg, None, 10000 if (failed or new_waiting) else 7000
                )
            finally:
                self._end_bypass_transition()

        self._begin_bypass_transition()
        try:
            self.controller.set_interception_async(False, bypass_done)
        except Exception as exc:
            self._end_bypass_transition()
            self._on_status_changed(self._status)
            self.show_toast(
                f"Couldn't bypass Gatekeeper: {exc}", None, 7000
            )

    def request_protection_state(self, turn_on: bool) -> None:
        if turn_on:
            if not self.controller.connected:
                self.restart_protection()
                return
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Question)
            box.setWindowTitle("Turn protection back on")
            box.setText("Turn OpenSnitch protection back on?")
            box.setInformativeText(
                "Apps will wait for your decision before connecting. Your existing "
                "permissions are kept."
            )
            on_btn = box.addButton("Turn protection on", QtWidgets.QMessageBox.AcceptRole)
            box.addButton("Cancel", QtWidgets.QMessageBox.RejectRole)
            clicked = self._exec_box(box)
            if clicked is not on_btn:
                return

            def done(res):
                if res.ok:
                    self.show_toast("Protection turned on", None, 4000)
                else:
                    self.show_toast(
                        f"Couldn't turn protection on: {res.error or 'unknown error'}",
                        None,
                        7000,
                    )

            self.controller.set_interception_async(True, done)
            return

        box = QtWidgets.QMessageBox(self)
        box.setIcon(QtWidgets.QMessageBox.Warning)
        box.setWindowTitle("Pause protection")
        box.setText("Pause OpenSnitch protection?")
        box.setInformativeText(
            "While protection is off, apps can connect without asking and Gatekeeper "
            "cannot block anything. Your existing permissions are kept. Pending "
            "decisions still wait for you."
        )
        pause_btn = box.addButton("Pause protection", QtWidgets.QMessageBox.DestructiveRole)
        box.addButton("Cancel", QtWidgets.QMessageBox.RejectRole)
        clicked = self._exec_box(box)
        if clicked is not pause_btn:
            return

        def done(res):
            if res.ok:
                self.show_toast("Protection paused — apps are not being checked", None, 6000)
            else:
                self.show_toast(
                    f"Couldn't pause protection: {res.error or 'unknown error'}",
                    None,
                    7000,
                )

        self.controller.set_interception_async(False, done)

    def restart_protection(self) -> None:
        status = self._status
        connected = bool(status.get("connected"))
        fw = bool(status.get("firewall_running"))
        if connected and fw:
            self.show_toast("Protection is already on", None, 4000)
            return
        if connected and not fw:
            self.request_protection_state(True)
            return
        systemd_available = os.path.isdir("/run/systemd/system") and bool(
            shutil.which("systemctl")
        )
        opensnitchd_bin = shutil.which("opensnitchd") or "/usr/bin/opensnitchd"
        command = f"sudo {opensnitchd_bin} -rules-path /etc/opensnitchd/rules"
        unit = _SERVICE_UNITS[0]
        if systemd_available:
            unit = opensnitch_service_unit()
            command = f"sudo systemctl restart {unit}"
        box = QtWidgets.QMessageBox(self)
        box.setIcon(QtWidgets.QMessageBox.Warning)
        box.setWindowTitle("Restart protection")
        box.setText("Protection is off — OpenSnitch's protection service is not connected.")
        if systemd_available:
            box.setInformativeText(
                "Restarting OpenSnitch requires administrator permission. Gatekeeper "
                "will ask the system to restart opensnitchd, then wait for it to "
                "reconnect. Restarting the protection service may briefly interrupt "
                "active connections, including remote-access or tether sessions. "
                "Gatekeeper never edits OpenSnitch configuration or rules."
            )
            restart_btn = box.addButton("Restart protection", QtWidgets.QMessageBox.AcceptRole)
            box.addButton("Cancel", QtWidgets.QMessageBox.RejectRole)
            clicked = self._exec_box(box)
            if clicked is not restart_btn:
                return
            if shutil.which("pkexec"):
                try:
                    proc = subprocess.Popen(
                        ["pkexec", "systemctl", "restart", unit],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    self._watch_restart(proc, command)
                    self.show_toast(
                        "Restart requested — waiting for OpenSnitch to reconnect…",
                        None,
                        6000,
                    )
                except OSError as exc:
                    self.show_toast(f"Couldn't request restart: {exc}", None, 7000)
            else:
                self.show_toast(
                    f"pkexec is not available; run “{command}” in a terminal.",
                    None,
                    9000,
                )
            return
        box.setInformativeText(
            "Gatekeeper cannot start root services directly on this system. Restart "
            "the OpenSnitch protection service using your system's service manager "
            "(for example “sudo systemctl restart opensnitch”), or start the "
            "configured opensnitchd only if it is not already running. Restarting may "
            "briefly interrupt active connections, including remote-access or tether "
            "sessions. Then check again."
        )
        check_btn = box.addButton("Check again", QtWidgets.QMessageBox.AcceptRole)
        copy_btn = box.addButton("Copy command", QtWidgets.QMessageBox.ActionRole)
        box.addButton("Close", QtWidgets.QMessageBox.RejectRole)
        clicked = self._exec_box(box)
        if clicked is copy_btn:
            QApplication.clipboard().setText(command)
            self.show_toast("Command copied", None, 4000)
        elif clicked is check_btn:
            if self.controller.connected:
                self.show_toast("OpenSnitch protection service is connected", None, 4000)
            else:
                self.show_toast(
                    "Still not connected. Start opensnitchd and try again.", None, 6000
                )

    def _watch_restart(self, proc, command: str) -> None:
        """Report a failed or cancelled restart instead of hiding it."""
        timer = QtCore.QTimer(self)
        timer.setInterval(300)

        def check() -> None:
            code = proc.poll()
            if code is None:
                return
            timer.stop()
            timer.deleteLater()
            if code == 0:
                return
            if code == 126:
                text = "Restart cancelled — protection is still off"
            else:
                text = (
                    f"OpenSnitch could not be restarted (error {code}). "
                    f"Try “{command}” in a terminal."
                )
            self.show_toast(text, None, 9000)

        timer.timeout.connect(check)
        timer.start()

    def _show_protection_details(self) -> None:
        self._select_page(3)
        self.settings_page.details_btn.setChecked(True)
        self.settings_page.status_details.setVisible(True)
        self.open_window(go_activity=False)

    # -- pending / tray / title / alerts ----------------------------------

    def _notification_active(self, key) -> bool:
        with self._notification_lock:
            return (
                key in self._notification_generations
                or key in self._active_notifications
            )

    def _report_expired(self, missed) -> None:
        """Say so when OpenSnitch stopped waiting before the user answered."""
        expired = {
            item.token for item in missed or () if getattr(item, "expired", False)
        }
        count = len(expired - self._seen_expired)
        self._seen_expired = expired
        if not count:
            return
        # Generic on purpose: tray messages cannot be recalled if the privacy
        # mask is turned on later, so never name the app or destination.
        noun = "1 connection was" if count == 1 else f"{count} connections were"
        text = (
            f"{noun} {unanswered_outcome_text(self.controller)} because nobody "
            "answered in time. Try again in the app to be asked again."
        )
        self.show_toast(text, None, 10000)
        if not self.isVisible() and not self.is_quiet():
            try:
                self.tray.showMessage(
                    "Gatekeeper — time ran out", text, icons.tray_icon(0, True), 10000
                )
            except Exception:
                LOG.exception("time-ran-out notification failed")

    def _on_pending_changed(self, pending, missed) -> None:
        groups = group_pending(pending)
        self._pending_groups_count = len(groups)
        current_keys = {g.group_key for g in groups}
        # Close notifications for requests that are no longer waiting right
        # away; new notifications are debounced below so bursty/transient
        # requests produce one calm popup instead of a series of flashes.
        self._close_stale_notifications(current_keys)
        self._notified_groups.intersection_update(current_keys)
        self._report_expired(missed)
        self._refresh_tray_and_title()
        if groups:
            self._notifications_dirty = True
            # Do not restart an active debounce timer on every pending update:
            # continuous events must not postpone the first notification
            # indefinitely.  Updates are picked up when the timer flushes.
            if not self._pending_notification_timer.isActive():
                self._pending_notification_timer.start()
        else:
            self._pending_notification_timer.stop()
            self._notifications_dirty = False
        self._update_telemetry_labels()

    @classmethod
    def _summary_signature(cls, groups, frozen: int, mask: bool) -> tuple:
        entries = tuple(
            sorted(
                (
                    (g.group_key, cls._group_connection_count(g))
                    for g in groups
                ),
                key=lambda item: repr(item[0]),
            )
        )
        return (entries, len(groups), int(frozen), bool(mask))

    @classmethod
    def _single_signature(cls, group, frozen: int, mask: bool) -> tuple:
        return (
            group.group_key,
            cls._group_connection_count(group),
            int(frozen),
            bool(mask),
        )

    def _flush_pending_notifications(self) -> None:
        self._notifications_dirty = False
        if self.is_quiet():
            return
        try:
            pending = list(self.controller.pending)
            groups = group_pending(pending)
        except Exception:
            return
        if not groups:
            return
        current_keys = {g.group_key for g in groups}
        self._close_stale_notifications(current_keys)
        new_groups = [g for g in groups if g.group_key not in self._notified_groups]
        self._notified_groups = current_keys
        mask = self._is_masked()
        summary_active = self._notification_active(_SUMMARY_NOTIFICATION_KEY)
        if len(groups) > 1:
            summary_sig = self._summary_signature(groups, len(pending), mask)
            with self._notification_lock:
                stored_sig = self._notification_signatures.get(
                    _SUMMARY_NOTIFICATION_KEY
                )
            summary_changed = bool(
                summary_active and stored_sig != summary_sig
            )
            summary_stale = bool(
                summary_active and self._summary_group_keys != current_keys
            )
            if (
                not summary_active
                or summary_stale
                or summary_changed
                or new_groups
            ):
                if not self.isActiveWindow():
                    QApplication.alert(self, 0)
                self._notify_pending_groups(groups, len(groups), len(pending))
        elif len(groups) == 1:
            group = groups[0]
            new_keys = {g.group_key for g in new_groups}
            single_sig = self._single_signature(group, len(pending), mask)
            with self._notification_lock:
                stored_sig = self._notification_signatures.get(group.group_key)
            signature_changed = bool(stored_sig != single_sig)
            if (
                group.group_key in new_keys
                or not self._notification_active(group.group_key)
                or signature_changed
            ):
                if not self.isActiveWindow():
                    QApplication.alert(self, 0)
                self._notify_pending_groups([group], 1, len(pending))

    def _refresh_tray_and_title(self) -> None:
        groups = self._pending_groups_count
        state = self._protection_state()
        protected = state == "protected"
        sig = (groups, state, self.is_quiet())
        if getattr(self, "_tray_sig", None) == sig:
            self._sync_bypass_controls()
            return
        self._tray_sig = sig
        icon = icons.tray_icon(groups, protected=protected)
        if state == "protected":
            status_text = "Protection is on"
        elif state == "bypassed":
            status_text = "Bypassed — not checking"
        else:
            status_text = "Protection off — not connected"
        if groups:
            unit = "decision" if groups == 1 else "decisions"
            title = f"(!) Gatekeeper — {groups} {unit} waiting"
            if state == "bypassed":
                title += " — Bypassed — not checking"
            elif state == "disconnected":
                title += " — Protection off — not connected"
            tooltip = title
        elif state == "protected":
            title = "Gatekeeper — Protection on"
            tooltip = title
        elif state == "bypassed":
            title = "Gatekeeper — Bypassed — not checking"
            tooltip = title
        else:
            title = "Gatekeeper — Protection off"
            tooltip = title
        if self.is_quiet():
            tooltip += " — Quiet mode"
        self.setWindowTitle(title)
        self.setWindowIcon(icon)
        self.tray.setIcon(icon)
        self.tray.setToolTip(tooltip)
        self.tray_status_action.setText(status_text)
        if hasattr(self, "tray_bypass_action"):
            self.tray_bypass_action.setText(
                "Restore protection"
                if state == "bypassed"
                else "Bypass Gatekeeper (allow everything)"
            )
        self._sync_bypass_controls()
        self.tray_decide_action.setVisible(groups > 0)
        if groups:
            self.tray_decide_action.setText(f"Decide waiting requests ({groups})…")

    @staticmethod
    def _fallback_notification_text(args: list, fallback=None) -> tuple[str, str]:
        if fallback is not None:
            try:
                title, body = fallback
                return str(title), str(body)
            except Exception:
                pass
        separator = None
        try:
            separator = args.index("--")
        except (AttributeError, ValueError):
            separator = None
        if separator is not None:
            tail = [str(part) for part in args[separator + 1 :]]
            if len(tail) >= 2:
                return tail[0], tail[1]
            if len(tail) == 1:
                return tail[0], ""
        if len(args) >= 2:
            return str(args[-2]), str(args[-1])
        if len(args) == 1:
            return str(args[0]), ""
        return "Gatekeeper — decision waiting", ""

    def _show_tray_fallback(self) -> None:
        """Show a generic tray notification that cannot leak destinations.

        Tray notifications cannot be reliably closed or replaced when the
        privacy mask toggles, so their body never contains destination text.
        """
        try:
            self.tray.showMessage(
                _TRAY_FALLBACK_TITLE,
                _TRAY_FALLBACK_BODY,
                icons.tray_icon(1, True),
                0,
            )
        except Exception:
            LOG.exception("tray notification fallback failed")

    def _notify_pending_groups(self, new_groups: list, total_groups: int, frozen: int) -> None:
        if QApplication.platformName() == "offscreen":
            return
        mask = self._is_masked()
        is_summary = total_groups > 1
        if is_summary:
            signature_groups = list(new_groups)
            current_keys = {g.group_key for g in new_groups}
            if not current_keys:
                try:
                    signature_groups = list(self.controller.pending_groups())
                    current_keys = {g.group_key for g in signature_groups}
                except Exception:
                    signature_groups = []
                    current_keys = set()
            close_ids: list[int] = []
            with self._notification_lock:
                self._summary_group_keys = set(current_keys)
                self._notification_signatures[_SUMMARY_NOTIFICATION_KEY] = (
                    self._summary_signature(
                        signature_groups, frozen, mask
                    )
                )
                # The summary now speaks for all waiting groups; do not leave
                # older per-group pointers beside it.
                for key in list(
                    set(self._notification_generations)
                    | set(self._active_notifications)
                ):
                    if key == _SUMMARY_NOTIFICATION_KEY or key not in current_keys:
                        continue
                    self._notification_generations.pop(key, None)
                    self._notification_signatures.pop(key, None)
                    nid = self._active_notifications.pop(key, None)
                    if nid is not None:
                        close_ids.append(int(nid))
            for nid in close_ids:
                self._close_notification_async(nid)
        if not is_summary:
            group = new_groups[0]
            with self._notification_lock:
                self._notification_signatures[group.group_key] = (
                    self._single_signature(group, frozen, mask)
                )
            if mask:
                # Never resolve or include app names/descriptions, script or
                # JAR basenames, or process paths while the mask is on.
                app_name = "Hidden app"
                dest = "Hidden destination"
            else:
                conn = group.representative.connection
                path = str(getattr(conn, "process_path", "") or "")
                args = list(getattr(conn, "process_args", []) or [])
                info = app_info(path, args) if path else None
                app_name = info.name if info else "Background process"
                try:
                    dest = self.controller.resolver.describe_connection(conn, False)
                except Exception:
                    dest = "a destination"
            if group.count > 1:
                body = (
                    f"{app_name} has tried {group.count} times to connect to {dest}. "
                    "OpenSnitch only waits about 2 minutes."
                )
            else:
                body = (
                    f"{app_name} wants to connect to {dest}. "
                    "OpenSnitch only waits about 2 minutes."
                )
        else:
            unit = "decision is" if total_groups == 1 else "decisions are"
            body = (
                f"{total_groups} {unit} waiting for your answer ({frozen} paused "
                f"connection{'s' if frozen != 1 else ''}). Open Gatekeeper to decide."
            )
        title = "Gatekeeper — decision waiting"
        icon_path = icons.notification_icon_path()
        group_key = new_groups[0].group_key if not is_summary else _SUMMARY_NOTIFICATION_KEY
        if shutil.which("notify-send"):
            args = ["notify-send", "-u", "critical", "-t", "0", "-a", "Gatekeeper"]
            if icon_path:
                args.extend(["-i", str(icon_path)])
            args.extend(["-p", "-A", "default=Review and decide"])
            args.extend(["--", title, body])
            if shutil.which("stdbuf"):
                args = ["stdbuf", "-oL"] + args
            try:
                self._spawn_notification(args, group_key, (title, body))
                return
            except Exception as exc:
                LOG.debug("notification spawn failed, using tray: %s", exc)
        self._show_tray_fallback()

    @staticmethod
    def _args_with_replace_id(args: list, replace_id: int) -> list | None:
        """Add notify-send --replace-id so existing popups update in place."""
        try:
            index = args.index("notify-send") + 1
        except ValueError:
            return None
        if "-r" in args or "--replace-id" in args:
            return list(args)
        return list(args[:index]) + ["-r", str(int(replace_id))] + list(args[index:])

    def _spawn_notification(self, args: list, group_key, fallback=None) -> None:
        """Run notify-send, remember its id, and take action clicks off-thread."""
        title, body = self._fallback_notification_text(args, fallback)
        spawn_args = list(args)
        with self._notification_lock:
            self._notification_seq += 1
            generation = self._notification_seq
            self._notification_generations[group_key] = generation
            # Keep the old id tracked until the replacement succeeds or the
            # failure path explicitly closes it; otherwise a failed replacement
            # leaves an untracked popup forever.
            old_nid = self._active_notifications.get(group_key)
        if old_nid is not None:
            replaced_args = self._args_with_replace_id(spawn_args, old_nid)
            if replaced_args is not None:
                spawn_args = replaced_args
            else:
                with self._notification_lock:
                    if self._active_notifications.get(group_key) == old_nid:
                        self._active_notifications.pop(group_key, None)
                self._close_notification_async(old_nid)

        def worker():
            proc = None
            try:
                try:
                    proc = subprocess.Popen(
                        spawn_args,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        bufsize=1,
                    )
                except Exception as exc:
                    LOG.debug("notify-send could not start: %s", exc)
                    try:
                        self.notification_spawn_failed.emit(
                            group_key, generation, (title, body)
                        )
                    except RuntimeError:
                        pass
                    return
                nid = None
                try:
                    first = (
                        (proc.stdout.readline() or "").strip()
                        if proc.stdout
                        else ""
                    )
                    try:
                        nid = int(first)
                    except (TypeError, ValueError):
                        nid = None
                    is_current = False
                    if nid is not None:
                        with self._notification_lock:
                            is_current = (
                                self._notification_generations.get(group_key)
                                == generation
                            )
                            if is_current:
                                self._active_notifications[group_key] = nid
                        if not is_current:
                            # A resolved/cancelled/superseded notification's id
                            # arrived late: close it right away and never store it.
                            self._close_notification_id(nid)
                    else:
                        with self._notification_lock:
                            is_current = (
                                self._notification_generations.get(group_key)
                                == generation
                            )
                        # notify-send started but exited without printing a
                        # notification id (no notification daemon/D-Bus, etc).
                        # Fall back to the tray instead of silently dropping it.
                        try:
                            if proc.poll() is None:
                                proc.wait(timeout=1)
                        except Exception:
                            try:
                                proc.terminate()
                            except Exception:
                                pass
                        if is_current:
                            try:
                                self.notification_spawn_failed.emit(
                                    group_key, generation, (title, body)
                                )
                            except RuntimeError:
                                pass
                        return
                    action = ""
                    if proc.stdout is not None:
                        for line in proc.stdout:
                            line = line.strip()
                            if line:
                                action = line
                    try:
                        proc.wait(timeout=1)
                    except Exception:
                        pass
                    with self._notification_lock:
                        still_current = (
                            self._notification_generations.get(group_key)
                            == generation
                        )
                        if (
                            still_current
                            and nid is not None
                            and self._active_notifications.get(group_key) == nid
                        ):
                            self._active_notifications.pop(group_key, None)
                    if still_current:
                        if action and nid is not None:
                            try:
                                self.notification_activated.emit(group_key)
                            except RuntimeError:
                                pass
                        try:
                            self.notification_closed.emit(
                                group_key,
                                generation,
                                bool(action and nid is not None),
                            )
                        except RuntimeError:
                            pass
                finally:
                    try:
                        if proc.poll() is None:
                            proc.terminate()
                    except Exception:
                        pass
            except Exception:
                LOG.exception("notification worker failed")

        def start_worker():
            threading.Thread(
                target=worker, daemon=True, name="gatekeeper-notify-send"
            ).start()

        try:
            start_worker()
        except Exception:
            self._on_notification_spawn_failed(
                group_key, generation, (title, body)
            )

    def _on_notification_spawn_failed(self, group_key, generation, fallback) -> None:
        old_nid = None
        with self._notification_lock:
            if self._notification_generations.get(group_key) != generation:
                return
            self._notification_generations.pop(group_key, None)
            self._notification_signatures.pop(group_key, None)
            old_nid = self._active_notifications.pop(group_key, None)
            if group_key == _SUMMARY_NOTIFICATION_KEY:
                self._summary_group_keys = set()
        if old_nid is not None:
            # The replacement never produced a notification id; close the old
            # popup so it does not linger untracked with stale wording.
            self._close_notification_async(int(old_nid))
        self._show_tray_fallback()

    def _on_notification_closed(self, group_key, generation, had_action) -> None:
        with self._notification_lock:
            if group_key == _SUMMARY_NOTIFICATION_KEY:
                if self._notification_generations.get(group_key) != generation:
                    return
            elif self._notification_generations.get(group_key) == generation:
                self._notification_generations.pop(group_key, None)
                self._active_notifications.pop(group_key, None)
                self._notification_signatures.pop(group_key, None)
                return
            else:
                return
            self._notification_generations.pop(group_key, None)
            self._active_notifications.pop(group_key, None)
            self._notification_signatures.pop(group_key, None)
            self._summary_group_keys = set()
        # The summary pointer is gone. Clear its coverage so any remaining
        # waiting groups can be re-notified on the next change or mask refresh.
        try:
            current_keys = {
                g.group_key for g in self.controller.pending_groups()
            }
        except Exception:
            current_keys = set()
        self._notified_groups.difference_update(current_keys)

    def _close_notification_id(self, nid: int) -> None:
        # If neither gdbus nor dbus-send is available this popup cannot be
        # withdrawn on mask changes; all tray fallbacks therefore use generic
        # destination-free wording (see _TRAY_FALLBACK_BODY).
        if shutil.which("gdbus"):
            cmd = [
                "gdbus", "call", "--session",
                "--dest", "org.freedesktop.Notifications",
                "--object-path", "/org/freedesktop/Notifications",
                "--method", "org.freedesktop.Notifications.CloseNotification",
                str(int(nid)),
            ]
            try:
                res = subprocess.run(
                    cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                if res.returncode == 0:
                    return
            except Exception:
                pass
        try:
            subprocess.run(
                [
                    "dbus-send", "--session", "--type=method_call",
                    "--dest=org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications.CloseNotification",
                    f"uint32:{int(nid)}",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
        except Exception:
            pass

    def _close_notification_async(self, nid: int) -> None:
        if nid is None:
            return
        try:
            threading.Thread(
                target=self._close_notification_id,
                args=(int(nid),),
                daemon=True,
                name="gatekeeper-close-notification",
            ).start()
        except Exception:
            LOG.debug("could not start notification close thread", exc_info=True)

    def _close_stale_notifications(self, current_keys: set) -> None:
        current_keys = set(current_keys)
        stale_ids: list[int] = []
        with self._notification_lock:
            for key in list(
                set(self._notification_generations)
                | set(self._active_notifications)
            ):
                if key == _SUMMARY_NOTIFICATION_KEY:
                    continue
                if key not in current_keys:
                    self._notification_generations.pop(key, None)
                    self._notification_signatures.pop(key, None)
                    nid = self._active_notifications.pop(key, None)
                    if nid is not None:
                        stale_ids.append(int(nid))
            has_summary = (
                _SUMMARY_NOTIFICATION_KEY in self._notification_generations
                or _SUMMARY_NOTIFICATION_KEY in self._active_notifications
            )
            # While multiple groups remain waiting, keep the single summary
            # notification alive and update it in place via --replace-id.
            summary_valid = bool(has_summary and len(current_keys) > 1)
            if has_summary and not summary_valid:
                self._notification_generations.pop(
                    _SUMMARY_NOTIFICATION_KEY, None
                )
                self._notification_signatures.pop(
                    _SUMMARY_NOTIFICATION_KEY, None
                )
                nid = self._active_notifications.pop(
                    _SUMMARY_NOTIFICATION_KEY, None
                )
                if nid is not None:
                    stale_ids.append(int(nid))
                self._summary_group_keys = set()
                # Closing/replacing a multi-group summary frees its groups to
                # be re-notified (individually or as a fresh summary).
                self._notified_groups.difference_update(current_keys)
            self._notified_groups.intersection_update(current_keys)
            # Drop signatures for notifications no longer tracked at all.
            live_keys = (
                set(self._notification_generations)
                | set(self._active_notifications)
            )
            for key in list(self._notification_signatures):
                if key not in live_keys:
                    self._notification_signatures.pop(key, None)
        for nid in stale_ids:
            self._close_notification_async(nid)

    def _close_all_notifications(self) -> None:
        self._close_stale_notifications(set())
        with self._notification_lock:
            self._summary_group_keys = set()
            self._notification_signatures.clear()

    def _on_notification_activated(self, group_key) -> None:
        self.open_window(go_activity=True)
        if group_key is None or group_key == _SUMMARY_NOTIFICATION_KEY:
            # Tray fallbacks and multi-group summaries open the waiting queue
            # on Activity, never an arbitrary group's decision dialog.
            return
        try:
            current_keys = {
                g.group_key for g in self.controller.pending_groups()
            }
        except Exception:
            current_keys = set()
        if group_key not in current_keys:
            # Stale action click: focus Activity only, never open another one.
            return
        self.activity_page.open_decision_dialog(group_key)

    def _on_tray_activated(self, reason) -> None:
        if reason in (
            QtWidgets.QSystemTrayIcon.Trigger,
            QtWidgets.QSystemTrayIcon.MiddleClick,
            QtWidgets.QSystemTrayIcon.DoubleClick,
        ):
            self.open_window(go_activity=True)

    def open_window(self, go_activity: bool = False) -> None:
        if go_activity:
            self._select_page(0)
        if self.isMinimized():
            self.showNormal()
        else:
            self.show()
        self.raise_()
        self.activateWindow()
        if QApplication.platformName() != "offscreen":
            self.maybe_show_welcome()

    # -- dialogs -----------------------------------------------------------

    def _exec_box(self, box: QtWidgets.QMessageBox):
        """Run a parented message box without leaking it as a child widget."""
        box.exec_()
        clicked = box.clickedButton()
        box.deleteLater()
        return clicked

    def _exec_dialog(self, dialog: QtWidgets.QDialog) -> int:
        try:
            return dialog.exec_()
        finally:
            dialog.deleteLater()

    def show_welcome(self, force: bool = False) -> None:
        if not force and self.settings.value("onboarding/seen", False, type=bool):
            return
        dialog = WelcomeDialog(self)
        self._exec_dialog(dialog)
        self.settings.setValue("onboarding/seen", True)
        self.settings.sync()

    def maybe_show_welcome(self) -> None:
        if not self.settings.value("onboarding/seen", False, type=bool):
            self.show_welcome(force=True)

    def _open_advanced(self) -> None:
        dialog = AdvancedDialog(self.controller, self)
        self._exec_dialog(dialog)

    # -- close / quit ------------------------------------------------------

    def _tray_available(self) -> bool:
        if QApplication.platformName() == "offscreen":
            return True
        try:
            return bool(
                QtWidgets.QSystemTrayIcon.isSystemTrayAvailable()
                and self.tray.isVisible()
            )
        except Exception:
            return False

    def closeEvent(self, event) -> None:
        if self._force_quit:
            self._disconnect_global_signals()
            event.accept()
            return
        event.ignore()
        if not self._tray_available():
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Information)
            box.setWindowTitle("Quit Gatekeeper?")
            box.setText(
                "This desktop does not provide a system tray, so Gatekeeper "
                "cannot keep running in the background."
            )
            box.setInformativeText(
                "Closing the window will quit Gatekeeper. " + self._quit_consequence()
            )
            quit_btn = box.addButton("Quit Gatekeeper", QtWidgets.QMessageBox.DestructiveRole)
            box.addButton("Cancel", QtWidgets.QMessageBox.RejectRole)
            clicked = self._exec_box(box)
            if clicked is quit_btn:
                self.request_quit()
            return
        self.hide()
        if QApplication.platformName() == "offscreen":
            return
        explained = self.settings.value("ui/close_to_tray_explained", False, type=bool)
        if not explained:
            self.settings.setValue("ui/close_to_tray_explained", True)
            self.settings.sync()
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Information)
            box.setWindowTitle("Still watching in the tray")
            box.setText(
                "Gatekeeper keeps running in the system tray so it can show waiting "
                "decisions right away."
            )
            box.setInformativeText(
                "Left-click the tray icon to reopen it, or choose "
                "“Quit Gatekeeper” from the tray menu to exit completely."
            )
            box.addButton("OK", QtWidgets.QMessageBox.AcceptRole)
            self._exec_box(box)

    def _quit_consequence(self) -> str:
        outcome = unanswered_outcome_text(self.controller)
        return (
            "Without Gatekeeper nobody can answer, so connections that have no "
            f"saved permission will be {outcome} until you open it again. Saved "
            "permissions keep working."
        )

    def request_quit(self) -> None:
        pending = self.controller.pending_groups()
        if pending:
            total = sum(g.count for g in pending)
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Warning)
            box.setWindowTitle("Decisions are still waiting")
            box.setText(
                f"{len(pending)} decision{'s are' if len(pending) != 1 else ' is'} "
                f"still waiting ({total} paused connection{'s' if total != 1 else ''})."
            )
            box.setInformativeText(
                self._quit_consequence() + " Quit anyway?"
            )
            keep_btn = box.addButton(
                "Keep Gatekeeper running", QtWidgets.QMessageBox.RejectRole
            )
            quit_btn = box.addButton("Quit anyway", QtWidgets.QMessageBox.DestructiveRole)
            box.setDefaultButton(keep_btn)
            clicked = self._exec_box(box)
            if clicked is not quit_btn:
                return
        if not self.end_timed_bypass_now():
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Warning)
            box.setWindowTitle("Protection is still off")
            box.setText("Gatekeeper couldn't turn protection back on.")
            box.setInformativeText(
                "If you quit now, the 15-minute bypass will not end by itself and "
                "every app can keep connecting without asking."
            )
            box.addButton("Keep Gatekeeper running", QtWidgets.QMessageBox.RejectRole)
            leave_btn = box.addButton(
                "Quit anyway", QtWidgets.QMessageBox.DestructiveRole
            )
            if self._exec_box(box) is not leave_btn:
                return
            self._clear_timed_bypass()
        self._force_quit = True
        self._disconnect_global_signals()
        try:
            self._pending_notification_timer.stop()
        except Exception:
            pass
        self._close_all_notifications()
        self.tray.hide()
        self.controller.shutdown()
        self.app.quit()

    def shutdown(self) -> None:
        self.end_timed_bypass_now()
        self._force_quit = True
        self._disconnect_global_signals()
        try:
            self._pending_notification_timer.stop()
        except Exception:
            pass
        self._close_all_notifications()
        try:
            self.tray.hide()
        except Exception:
            pass
        self.controller.shutdown()
