"""Regression tests for MainWindow responsive/theme/bypass fixes.

Run with:
    QT_QPA_PLATFORM=offscreen python3 -m unittest tests.test_main_window_fixes -v
"""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5 import QtWidgets  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402
from PyQt5.QtGui import QColor, QPalette  # noqa: E402

from gatekeeper.daemon_server import (  # noqa: E402
    GatekeeperService,
    OperationResult,
)
from gatekeeper.gui import favicons, main_window as mw  # noqa: E402
from gatekeeper.gui.controller import CoreBridge, GatekeeperController  # noqa: E402
from gatekeeper.gui.main_window import MainWindow  # noqa: E402
from gatekeeper.gui.theme import apply_theme  # noqa: E402


def _pump(app, ms: float = 40.0) -> None:
    end = time.monotonic() + ms / 1000.0
    while time.monotonic() < end:
        app.processEvents()
        time.sleep(0.005)


def _wait_until(app, predicate, timeout: float = 2.0, message: str = "") -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        try:
            if predicate():
                return
        except Exception:
            pass
        time.sleep(0.01)
    app.processEvents()
    raise AssertionError(message or "condition not met before timeout")


class MainWindowFixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        apply_theme(cls.app, "auto")

    def setUp(self):
        # Keep tests hermetic: do not scan the developer's real browser
        # favicon profiles during offscreen window construction.
        library = getattr(favicons, "_DEFAULT_LIBRARY", None)
        stop = getattr(library, "stop", None)
        if callable(stop):
            try:
                stop()
            except Exception:
                pass
        default_library = favicons.FaviconLibrary()
        library_patcher = mock.patch.object(
            favicons, "_DEFAULT_LIBRARY", default_library
        )
        library_patcher.start()
        self.addCleanup(library_patcher.stop)
        for target, attribute, replacement in (
            (favicons, "preload", lambda: None),
            (favicons.FaviconLibrary, "start_background_load", lambda self: None),
            (favicons.FaviconLibrary, "icon_bytes_for_host", lambda self, host: None),
        ):
            patcher = mock.patch.object(target, attribute, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.settings = QSettings(
            os.path.join(self.tempdir.name, "gatekeeper.ini"), QSettings.IniFormat
        )
        self.settings.setValue("onboarding/seen", True)
        self.settings.setValue("ui/close_to_tray_explained", True)
        self.settings.setValue("privacy/mask", False)
        self.socket_uri = f"unix://{self.tempdir.name}/osui.sock"
        self.bridge = CoreBridge()
        self.service = GatekeeperService(event_sink=self.bridge.emit_event)
        self.controller = GatekeeperController(
            self.service,
            self.bridge,
            self.socket_uri,
            settings=self.settings,
            whois_enabled=False,
            sample_interval=0.25,
        )
        self.window = MainWindow(self.controller, self.app, self.socket_uri)
        self.original_controller = self.window.controller

    def tearDown(self):
        try:
            self.window._force_quit = True
            self.window.close()
            self.window.tray.hide()
        except Exception:
            pass
        try:
            self.app.paletteChanged.disconnect(self.window._on_palette_changed)
        except Exception:
            pass
        try:
            self.controller.shutdown()
        except Exception:
            pass
        _pump(self.app, 20)

    def test_responsive_header_is_correct_for_fresh_window_at_1024_before_show(self):
        # Resize before the window is shown: isVisible() is False for every
        # child while hidden, so the first show must still apply the layout.
        self.window.resize(1024, 640)
        self.app.processEvents()
        self.window.show()
        self.app.processEvents()
        self.assertTrue(self.window.brand_sub.isHidden())
        self.assertTrue(self.window.telemetry_label.isHidden())
        self.assertFalse(self.window.brand_sub.isVisible())
        self.assertFalse(self.window.telemetry_label.isVisible())

        self.window.resize(1200, 720)
        self.app.processEvents()
        self.assertFalse(self.window.brand_sub.isHidden())
        self.assertFalse(self.window.telemetry_label.isHidden())

    def test_settings_restore_toggle_enabled_when_disconnected(self):
        self.window._on_status_changed(
            {"connected": False, "firewall_running": False}
        )
        self.assertFalse(self.window.bypass_action.isEnabled())
        self.assertFalse(self.window.tray_bypass_action.isEnabled())
        self.assertTrue(self.window.settings_page.toggle_btn.isEnabled())

        self.window._begin_bypass_transition()
        self.assertFalse(self.window.settings_page.toggle_btn.isEnabled())
        self.window._end_bypass_transition()
        self.assertTrue(self.window.settings_page.toggle_btn.isEnabled())
        self.assertFalse(self.window.bypass_action.isEnabled())

    def test_bypass_fallback_keeps_learn_false_without_ignore_stale(self):
        class LearnOnlyController:
            def __init__(self):
                self.groups = [
                    SimpleNamespace(group_key=("g1",), tokens=[1], count=1)
                ]
                self.calls = []
                self.callback = None

            def pending_groups(self):
                return list(self.groups)

            def set_interception_async(self, enabled, callback=None):
                self.callback = callback

            def resolve_pending(
                self, tokens, action, duration, scope="app", learn=True
            ):
                self.calls.append(
                    (tuple(tokens), action, duration, scope, bool(learn))
                )
                self.groups = []
                return OperationResult(True)

        fake = LearnOnlyController()
        self.window.controller = fake
        try:
            self.window._status = {
                "connected": True,
                "firewall_running": True,
            }
            self.window._on_status_changed(self.window._status)
            self.window._set_bypass(True)
            self.assertIsNotNone(fake.callback)
            fake.callback(OperationResult(True))
        finally:
            self.window.controller = self.original_controller
        self.assertEqual(
            fake.calls, [((1,), "allow", "once", "app", False)]
        )

    def test_theme_changed_refreshes_pages_drawers_previews_and_chrome(self):
        settings_stub = SimpleNamespace(
            set_theme=mock.Mock(),
            refresh_theme_previews=mock.Mock(),
            toggle_btn=None,
        )
        activity_stub = SimpleNamespace(refresh_theme=mock.Mock())
        apps_drawer = SimpleNamespace(refresh_theme=mock.Mock())
        apps_stub = SimpleNamespace(
            refresh_theme=mock.Mock(), drawer=apps_drawer
        )
        network_detail = SimpleNamespace(refresh_theme=mock.Mock())
        network_stub = SimpleNamespace(
            refresh_theme=mock.Mock(), detail=network_detail
        )
        permissions_stub = SimpleNamespace(refresh_theme=mock.Mock())
        saved = (
            self.window.settings_page,
            self.window.activity_page,
            self.window.apps_page,
            self.window.network_page,
            self.window.permissions_page,
        )
        self.window.settings_page = settings_stub
        self.window.activity_page = activity_stub
        self.window.apps_page = apps_stub
        self.window.network_page = network_stub
        self.window.permissions_page = permissions_stub
        try:
            with mock.patch.object(mw.theme, "apply_theme") as apply, mock.patch.object(
                mw.theme, "clear_preview_cache"
            ) as clear, mock.patch.object(
                self.window, "_refresh_chrome_icons"
            ) as refresh_icons:
                self.window._on_theme_changed("obsidian")
        finally:
            (
                self.window.settings_page,
                self.window.activity_page,
                self.window.apps_page,
                self.window.network_page,
                self.window.permissions_page,
            ) = saved
        apply.assert_called_once_with(self.app, "obsidian")
        clear.assert_called_once_with()
        refresh_icons.assert_called_once_with()
        settings_stub.set_theme.assert_called_once_with("obsidian")
        settings_stub.refresh_theme_previews.assert_called_once_with()
        activity_stub.refresh_theme.assert_called_once_with()
        apps_stub.refresh_theme.assert_called_once_with()
        apps_drawer.refresh_theme.assert_called_once_with()
        network_stub.refresh_theme.assert_called_once_with()
        network_detail.refresh_theme.assert_called_once_with()
        permissions_stub.refresh_theme.assert_called_once_with()

    def test_theme_changed_falls_back_to_legacy_page_refresh_methods(self):
        settings_stub = SimpleNamespace(
            set_theme=mock.Mock(), refresh=mock.Mock(), toggle_btn=None
        )
        activity_stub = SimpleNamespace(
            _rebuild_pending=mock.Mock(), _rebuild_connections=mock.Mock()
        )
        apps_stub = SimpleNamespace(
            _refresh_apps=mock.Mock(), _refresh_open_drawer=mock.Mock()
        )
        network_stub = SimpleNamespace(
            _detail_sig="stale", _update_view=mock.Mock()
        )
        permissions_stub = SimpleNamespace(_rebuild=mock.Mock())
        saved = (
            self.window.settings_page,
            self.window.activity_page,
            self.window.apps_page,
            self.window.network_page,
            self.window.permissions_page,
        )
        self.window.settings_page = settings_stub
        self.window.activity_page = activity_stub
        self.window.apps_page = apps_stub
        self.window.network_page = network_stub
        self.window.permissions_page = permissions_stub
        try:
            with mock.patch.object(mw.theme, "apply_theme"), mock.patch.object(
                mw.theme, "clear_preview_cache"
            ), mock.patch.object(self.window, "_refresh_chrome_icons"):
                self.window._on_theme_changed("arctic")
        finally:
            (
                self.window.settings_page,
                self.window.activity_page,
                self.window.apps_page,
                self.window.network_page,
                self.window.permissions_page,
            ) = saved
        settings_stub.set_theme.assert_called_once_with("arctic")
        settings_stub.refresh.assert_called_once_with()
        activity_stub._rebuild_pending.assert_called_once_with()
        activity_stub._rebuild_connections.assert_called_once_with(
            force_inspector=True
        )
        apps_stub._refresh_apps.assert_called_once_with(force_render=True)
        apps_stub._refresh_open_drawer.assert_called_once_with(force=True)
        self.assertIsNone(network_stub._detail_sig)
        network_stub._update_view.assert_called_once_with()
        permissions_stub._rebuild.assert_called_once_with()

    def test_palette_change_refreshes_chrome_icons_and_redraws(self):
        old_palette = QPalette(self.app.palette())
        dark = QPalette()
        dark.setColor(QPalette.Window, QColor("#202225"))
        dark.setColor(QPalette.WindowText, QColor("#f2f2f2"))
        dark.setColor(QPalette.Base, QColor("#181a1c"))
        dark.setColor(QPalette.Text, QColor("#f2f2f2"))
        dark.setColor(QPalette.Button, QColor("#2b2e31"))
        dark.setColor(QPalette.ButtonText, QColor("#f2f2f2"))
        dark.setColor(QPalette.Highlight, QColor("#3daee9"))
        dark.setColor(QPalette.HighlightedText, QColor("#ffffff"))
        try:
            apply_theme(self.app, "auto")
            with mock.patch.object(
                mw.icons, "nav_icon", wraps=mw.icons.nav_icon
            ) as nav_icon, mock.patch.object(
                mw.icons, "search_icon", wraps=mw.icons.search_icon
            ) as search_icon, mock.patch.object(
                self.window, "_refresh_theme_views"
            ) as refresh_views:
                self.app.setPalette(dark)
                self.app.processEvents()
            self.assertTrue(refresh_views.called)
            self.assertGreaterEqual(
                nav_icon.call_count, len(self.window.nav_buttons)
            )
            self.assertGreaterEqual(search_icon.call_count, 1)
        finally:
            self.app.setPalette(old_palette)
            apply_theme(self.app, "auto")
            _pump(self.app, 20)

    def test_palette_change_refreshes_theme_previews_and_theme_hooks(self):
        settings_stub = SimpleNamespace(
            set_theme=mock.Mock(),
            refresh_theme_previews=mock.Mock(),
            toggle_btn=None,
        )
        activity_stub = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        apps_drawer = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        apps_stub = SimpleNamespace(
            refresh_theme=mock.Mock(),
            refresh_favicons=mock.Mock(),
            drawer=apps_drawer,
        )
        network_detail = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        network_stub = SimpleNamespace(
            refresh_theme=mock.Mock(),
            refresh_favicons=mock.Mock(),
            detail=network_detail,
        )
        permissions_stub = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        saved = (
            self.window.settings_page,
            self.window.activity_page,
            self.window.apps_page,
            self.window.network_page,
            self.window.permissions_page,
        )
        self.window.settings_page = settings_stub
        self.window.activity_page = activity_stub
        self.window.apps_page = apps_stub
        self.window.network_page = network_stub
        self.window.permissions_page = permissions_stub
        try:
            with mock.patch.object(mw.theme, "apply_theme") as apply, mock.patch.object(
                mw.theme, "clear_preview_cache"
            ) as clear, mock.patch.object(
                self.window, "_refresh_chrome_icons"
            ) as refresh_icons:
                self.window._on_palette_changed()
        finally:
            (
                self.window.settings_page,
                self.window.activity_page,
                self.window.apps_page,
                self.window.network_page,
                self.window.permissions_page,
            ) = saved
        apply.assert_called_once_with(self.app, "auto")
        clear.assert_called_once_with()
        refresh_icons.assert_called_once_with()
        settings_stub.refresh_theme_previews.assert_called_once_with()
        settings_stub.set_theme.assert_not_called()
        activity_stub.refresh_theme.assert_called_once_with()
        activity_stub.refresh_favicons.assert_not_called()
        apps_stub.refresh_theme.assert_called_once_with()
        apps_stub.refresh_favicons.assert_not_called()
        apps_drawer.refresh_theme.assert_called_once_with()
        network_stub.refresh_theme.assert_called_once_with()
        network_stub.refresh_favicons.assert_not_called()
        network_detail.refresh_theme.assert_called_once_with()
        permissions_stub.refresh_theme.assert_called_once_with()
        permissions_stub.refresh_favicons.assert_not_called()

    def test_favicon_load_uses_favicon_hooks_not_theme_refresh(self):
        saved = (
            self.window.activity_page,
            self.window.apps_page,
            self.window.network_page,
            self.window.permissions_page,
        )
        activity_stub = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        apps_drawer = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        apps_stub = SimpleNamespace(
            refresh_theme=mock.Mock(),
            refresh_favicons=mock.Mock(),
            drawer=apps_drawer,
        )
        network_detail = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        network_stub = SimpleNamespace(
            refresh_theme=mock.Mock(),
            refresh_favicons=mock.Mock(),
            detail=network_detail,
        )
        permissions_stub = SimpleNamespace(
            refresh_theme=mock.Mock(), refresh_favicons=mock.Mock()
        )
        self.window.activity_page = activity_stub
        self.window.apps_page = apps_stub
        self.window.network_page = network_stub
        self.window.permissions_page = permissions_stub
        try:
            self.window._on_favicons_loaded()
        finally:
            (
                self.window.activity_page,
                self.window.apps_page,
                self.window.network_page,
                self.window.permissions_page,
            ) = saved
        for page in (
            activity_stub,
            apps_stub,
            network_stub,
            permissions_stub,
        ):
            page.refresh_favicons.assert_called_once_with()
            page.refresh_theme.assert_not_called()
        apps_drawer.refresh_favicons.assert_called_once_with()
        network_detail.refresh_favicons.assert_called_once_with()

    def test_sidebar_daemon_version_hidden_while_mask_on_and_restored(self):
        with mock.patch.object(
            self.window.controller, "daemon_version", return_value="1.6.10"
        ):
            self.window._on_status_changed(
                {"connected": True, "firewall_running": True}
            )
            self.assertIn("1.6.10", self.window.sidebar_daemon.text())
            self.window._on_mask_changed(True)
            masked_text = self.window.sidebar_daemon.text()
            self.assertNotIn("1.6.10", masked_text)
            self.assertIn("Hidden details", masked_text)
            self.window._on_mask_changed(False)
            self.assertIn("1.6.10", self.window.sidebar_daemon.text())

    def test_favicon_loaded_callback_removal_api_is_safe_and_idempotent(self):
        lib = favicons.FaviconLibrary()
        calls = []

        def callback():
            calls.append(1)

        lib.add_loaded_callback(callback)
        lib.add_loaded_callback(callback)  # duplicate registration is ignored
        self.assertEqual(lib._loaded_callbacks.count(callback), 1)
        lib.remove_loaded_callback(callback)
        self.assertEqual(lib._loaded_callbacks, [])
        lib.remove_loaded_callback(callback)  # removing again is safe
        # Even duplicate internal entries are all removed.
        lib._loaded_callbacks.extend([callback, callback])
        lib.remove_loaded_callback(callback)
        self.assertEqual(lib._loaded_callbacks, [])

        with mock.patch.object(favicons, "_DEFAULT_LIBRARY", lib):
            favicons.add_loaded_callback(callback)
            self.assertIn(callback, lib._loaded_callbacks)
            favicons.remove_loaded_callback(callback)
            self.assertNotIn(callback, lib._loaded_callbacks)
        lib.load_sync()
        self.assertEqual(calls, [])

    def test_hide_to_tray_keeps_global_handlers_until_force_close(self):
        window = self.window
        lib = favicons.get_library()
        callback = window._favicon_loaded_callback
        connection = window._palette_changed_connection
        self.assertIsNotNone(callback)
        self.assertIsNotNone(connection)
        self.assertIn(callback, lib._loaded_callbacks)
        emitted = []
        window.favicons_loaded.connect(lambda: emitted.append(1))

        # Ordinary close hides to tray and must keep live refresh hooks.
        window.close()
        self.assertFalse(window._force_quit)
        self.assertFalse(window._global_signals_cleaned)
        self.assertIs(window._palette_changed_connection, connection)
        self.assertIn(callback, lib._loaded_callbacks)

        # Force close is permanent: disconnect, unregister, and ignore late
        # callbacks even if a background scan already snapshotted the bound
        # method.
        window._force_quit = True
        window.close()
        self.assertTrue(window._global_signals_cleaned)
        self.assertIsNone(window._palette_changed_connection)
        self.assertIsNone(window._favicon_loaded_callback)
        self.assertNotIn(callback, lib._loaded_callbacks)
        with self.assertRaises(TypeError):
            self.app.paletteChanged.disconnect(connection)
        if hasattr(self.app, "themeChanged"):
            theme_connection = getattr(window, "_theme_changed_connection", None)
            self.assertIsNone(theme_connection)
        callback()
        _pump(self.app, 20)
        self.assertEqual(emitted, [])

    def test_palette_reentrancy_guard_runs_refresh_once(self):
        window = self.window
        refresh_calls = []

        def nested_refresh():
            refresh_calls.append("views")
            # A nested palette signal while refreshing must be ignored.
            window._on_palette_changed()

        with mock.patch.object(
            window, "_refresh_theme_views", side_effect=nested_refresh
        ), mock.patch.object(window, "_refresh_theme_previews") as previews, \
                mock.patch.object(window, "_refresh_chrome_icons") as icons, \
                mock.patch.object(mw.theme, "apply_theme") as apply, \
                mock.patch.object(mw.theme, "clear_preview_cache") as clear:
            window._on_palette_changed()
        self.assertEqual(refresh_calls, ["views"])
        previews.assert_called_once_with()
        icons.assert_called_once_with()
        apply.assert_called_once_with(self.app, "auto")
        clear.assert_called_once_with()
        self.assertFalse(window._handling_palette_change)
        self.assertFalse(window._global_signals_cleaned)

    def test_palette_handler_ignores_feedback_while_theme_is_being_applied(self):
        window = self.window
        with mock.patch.object(
            self.app, "_gatekeeper_applying_theme", True, create=True
        ), mock.patch.object(window, "_refresh_theme_views") as views, \
                mock.patch.object(window, "_refresh_theme_previews") as previews, \
                mock.patch.object(mw.theme, "apply_theme") as apply:
            window._on_palette_changed()
        views.assert_not_called()
        previews.assert_not_called()
        apply.assert_not_called()

    def test_favicons_loaded_signal_refreshes_views(self):
        saved_activity = self.window.activity_page
        saved_apps = self.window.apps_page
        saved_network = self.window.network_page
        saved_permissions = self.window.permissions_page
        activity_stub = SimpleNamespace(refresh_favicons=mock.Mock())
        apps_stub = SimpleNamespace(refresh_favicons=mock.Mock())
        network_stub = SimpleNamespace(refresh_favicons=mock.Mock())
        permissions_stub = SimpleNamespace(refresh_favicons=mock.Mock())
        self.window.activity_page = activity_stub
        self.window.apps_page = apps_stub
        self.window.network_page = network_stub
        self.window.permissions_page = permissions_stub
        try:
            self.window._notify_favicons_loaded()
            _wait_until(
                self.app,
                lambda: activity_stub.refresh_favicons.called,
                message="favicons-loaded refresh did not run",
            )
        finally:
            self.window.activity_page = saved_activity
            self.window.apps_page = saved_apps
            self.window.network_page = saved_network
            self.window.permissions_page = saved_permissions
        activity_stub.refresh_favicons.assert_called_once_with()
        apps_stub.refresh_favicons.assert_called_once_with()
        network_stub.refresh_favicons.assert_called_once_with()
        permissions_stub.refresh_favicons.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
