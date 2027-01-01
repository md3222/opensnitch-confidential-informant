"""Focused offscreen tests for notification lifecycle and bypass safety.

Run with:
    QT_QPA_PLATFORM=offscreen python3 -m unittest tests.test_notifications -v
"""

from __future__ import annotations

import os
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5 import QtWidgets  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402

from gatekeeper.daemon_server import (  # noqa: E402
    GatekeeperService,
    OperationResult,
)
from gatekeeper.gui import favicons  # noqa: E402
from gatekeeper.gui.controller import CoreBridge, GatekeeperController  # noqa: E402
from gatekeeper.gui.main_window import (  # noqa: E402
    MainWindow,
    _SUMMARY_NOTIFICATION_KEY,
    _TRAY_FALLBACK_BODY,
    _TRAY_FALLBACK_TITLE,
)
from gatekeeper.gui.theme import apply_theme  # noqa: E402


def _pump(app, ms: float = 60.0) -> None:
    end = time.monotonic() + ms / 1000.0
    while time.monotonic() < end:
        app.processEvents()
        time.sleep(0.005)


def _wait_until(app, predicate, timeout: float = 4.0, message: str = "") -> None:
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


class _BlockingStdout:
    """Fake notify-send stdout that can delay its id and stay open."""

    def __init__(self, first_line: str, id_event: threading.Event, finish_event: threading.Event):
        self._first_line = first_line
        self.id_event = id_event
        self.finish_event = finish_event
        self._first = True

    def readline(self) -> str:
        if self._first:
            self._first = False
            self.id_event.wait(3.0)
            return self._first_line
        return ""

    def __iter__(self):
        self.finish_event.wait(3.0)
        return iter(())


class _FakeProcess:
    def __init__(self, first_line: str = "", id_event=None, finish_event=None):
        self.id_event = id_event or threading.Event()
        self.finish_event = finish_event or threading.Event()
        self.stdout = _BlockingStdout(first_line, self.id_event, self.finish_event)
        self.terminated = False

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0 if (self.terminated or self.finish_event.is_set()) else None

    def terminate(self):
        self.terminated = True
        self.finish_event.set()


class _FakeBypassController:
    def __init__(self):
        self.groups = [
            SimpleNamespace(group_key=("g1",), tokens=[1, 2], count=2),
            SimpleNamespace(group_key=("g2",), tokens=[3], count=1),
        ]
        self.events = []
        self.callback = None
        self.pending = []
        self.missed = []

    def pending_groups(self):
        return list(self.groups)

    def set_interception_async(self, enabled, callback=None):
        self.events.append(("interception", bool(enabled)))
        self.callback = callback

    def resolve_pending(self, tokens, action, duration, scope="app"):
        self.events.append(("resolve", tuple(tokens), action, duration, scope))
        wanted = set(int(t) for t in tokens)
        for group in self.groups:
            group.tokens = [t for t in group.tokens if t not in wanted]
            group.count = len(group.tokens)
        self.groups = [group for group in self.groups if group.tokens]
        return OperationResult(True)


class NotificationAndBypassTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        apply_theme(cls.app)

    def setUp(self):
        library = getattr(favicons, "_DEFAULT_LIBRARY", None)
        stop = getattr(library, "stop", None)
        if callable(stop):
            try:
                stop()
            except Exception:
                pass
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
            self.controller.shutdown()
        except Exception:
            pass
        _pump(self.app, 40)

    # -- notifications -----------------------------------------------------

    def test_worker_spawn_failure_falls_back_to_tray_message(self):
        show = mock.Mock()
        self.window.tray.showMessage = show
        args = ["notify-send", "--", "Test title", "Test body"]
        with mock.patch(
            "gatekeeper.gui.main_window.subprocess.Popen",
            side_effect=OSError("notify-send vanished"),
        ):
            self.window._spawn_notification(args, ("group",))
            _wait_until(
                self.app,
                lambda: show.called,
                message="tray.showMessage fallback was not called",
            )
        title, body = show.call_args[0][:2]
        self.assertEqual(title, _TRAY_FALLBACK_TITLE)
        self.assertEqual(body, _TRAY_FALLBACK_BODY)
        self.assertNotIn(("group",), self.window._notification_generations)

    def test_worker_without_notification_id_falls_back_to_tray_message(self):
        show = mock.Mock()
        self.window.tray.showMessage = show
        finish = threading.Event()
        finish.set()
        proc = _FakeProcess("", finish_event=finish)
        with mock.patch(
            "gatekeeper.gui.main_window.subprocess.Popen", return_value=proc
        ):
            self.window._spawn_notification(
                ["notify-send", "--", "Test title", "Test body"], ("group",)
            )
            _wait_until(
                self.app,
                lambda: show.called,
                message="tray fallback was not called when notify-send printed no id",
            )
        title, body = show.call_args[0][:2]
        self.assertEqual(title, _TRAY_FALLBACK_TITLE)
        self.assertEqual(body, _TRAY_FALLBACK_BODY)
        self.assertNotIn(("group",), self.window._notification_generations)
        self.assertNotIn(("group",), self.window._active_notifications)

    def test_failed_replacement_closes_old_notification_and_cleans_tracking(self):
        key = ("replace-fail",)
        for mode in ("popen_error", "empty_stdout"):
            with self.subTest(mode=mode):
                show = mock.Mock()
                self.window.tray.showMessage = show
                self.window._active_notifications[key] = 123
                self.window._notification_generations[key] = 7
                self.window._notification_signatures[key] = ("old",)
                closed = []
                if mode == "popen_error":
                    popen_ctx = mock.patch(
                        "gatekeeper.gui.main_window.subprocess.Popen",
                        side_effect=OSError("notify-send vanished"),
                    )
                else:
                    finish = threading.Event()
                    finish.set()
                    popen_ctx = mock.patch(
                        "gatekeeper.gui.main_window.subprocess.Popen",
                        return_value=_FakeProcess("", finish_event=finish),
                    )
                with popen_ctx, mock.patch.object(
                    self.window, "_close_notification_id", side_effect=closed.append
                ):
                    self.window._spawn_notification(
                        ["notify-send", "--", "title", "secret.example.com"],
                        key,
                    )
                    _wait_until(
                        self.app,
                        lambda: 123 in closed and show.called,
                        message=f"old notification was not closed on {mode}",
                    )
                self.assertNotIn(key, self.window._active_notifications)
                self.assertNotIn(key, self.window._notification_generations)
                self.assertNotIn(key, self.window._notification_signatures)
                shown = " ".join(str(part) for part in show.call_args[0][:2])
                self.assertIn(_TRAY_FALLBACK_TITLE, shown)
                self.assertIn(_TRAY_FALLBACK_BODY, shown)
                self.assertNotIn("secret.example.com", shown)

    def test_summary_renotifies_in_place_when_paused_count_changes(self):
        key_a, key_b = ("summary-a",), ("summary-b",)
        groups = [
            SimpleNamespace(group_key=key_a, tokens=[1], count=1),
            SimpleNamespace(group_key=key_b, tokens=[2], count=1),
        ]
        fake = SimpleNamespace(
            pending=[object(), object()],
            pending_groups=lambda: list(groups),
            mask=False,
            resolver=SimpleNamespace(
                describe_connection=lambda conn, verbose=False: "example.com"
            ),
        )
        first_id = threading.Event()
        first_id.set()
        first_finish = threading.Event()
        proc1 = _FakeProcess("456\n", first_id, first_finish)
        second_id = threading.Event()
        second_id.set()
        second_finish = threading.Event()
        proc2 = _FakeProcess("789\n", second_id, second_finish)
        self.window.controller = fake
        self.window._notified_groups = {key_a, key_b}
        self.window._summary_group_keys = {key_a, key_b}
        self.window._active_notifications[_SUMMARY_NOTIFICATION_KEY] = 123
        self.window._notification_generations[_SUMMARY_NOTIFICATION_KEY] = 1
        try:
            with mock.patch(
                "gatekeeper.gui.main_window.group_pending", return_value=groups
            ), mock.patch(
                "gatekeeper.gui.main_window.QApplication.platformName",
                return_value="xcb",
            ), mock.patch(
                "gatekeeper.gui.main_window.shutil.which",
                side_effect=lambda name: (
                    f"/usr/bin/{name}" if name == "notify-send" else None
                ),
            ), mock.patch(
                "gatekeeper.gui.main_window.subprocess.Popen",
                side_effect=[proc1, proc2],
            ) as popen:
                self.window._flush_pending_notifications()
                _wait_until(
                    self.app,
                    lambda: self.window._active_notifications.get(
                        _SUMMARY_NOTIFICATION_KEY
                    )
                    == 456,
                    message="initial summary notification was not tracked",
                )
                first_args = popen.call_args_list[0][0][0]
                self.assertIn("-r", first_args)
                self.assertIn("123", first_args)
                self.assertIn("2 paused connections", first_args[-1])

                fake.pending = [object(), object(), object()]
                self.window._flush_pending_notifications()
                _wait_until(
                    self.app,
                    lambda: self.window._active_notifications.get(
                        _SUMMARY_NOTIFICATION_KEY
                    )
                    == 789,
                    message="updated summary notification was not tracked",
                )
                second_args = popen.call_args_list[1][0][0]
                self.assertIn("-r", second_args)
                self.assertIn("456", second_args)
                self.assertIn("2 decisions are waiting", second_args[-1])
                self.assertIn("3 paused connections", second_args[-1])
                first_finish.set()
                second_finish.set()
                _pump(self.app, 40)
        finally:
            self.window.controller = self.original_controller
            first_finish.set()
            second_finish.set()

    def test_single_group_retries_update_body_in_place(self):
        key = ("retry-group",)
        connection = SimpleNamespace(
            process_path="/usr/bin/firefox",
            process_args=[],
            dst_host="example.com",
        )
        group = SimpleNamespace(
            group_key=key,
            tokens=[1],
            count=1,
            representative=SimpleNamespace(connection=connection),
        )
        fake = SimpleNamespace(
            pending=[object()],
            pending_groups=lambda: [group],
            mask=False,
            resolver=SimpleNamespace(
                describe_connection=lambda conn, verbose=False: "example.com"
            ),
        )
        first_id = threading.Event()
        first_id.set()
        first_finish = threading.Event()
        proc1 = _FakeProcess("111\n", first_id, first_finish)
        second_id = threading.Event()
        second_id.set()
        second_finish = threading.Event()
        proc2 = _FakeProcess("222\n", second_id, second_finish)
        self.window.controller = fake
        self.window._notified_groups = set()
        self.window._notification_signatures.clear()
        try:
            with mock.patch(
                "gatekeeper.gui.main_window.group_pending", return_value=[group]
            ), mock.patch(
                "gatekeeper.gui.main_window.app_info",
                return_value=SimpleNamespace(name="Firefox"),
            ), mock.patch(
                "gatekeeper.gui.main_window.QApplication.platformName",
                return_value="xcb",
            ), mock.patch(
                "gatekeeper.gui.main_window.shutil.which",
                side_effect=lambda name: (
                    f"/usr/bin/{name}" if name == "notify-send" else None
                ),
            ), mock.patch(
                "gatekeeper.gui.main_window.subprocess.Popen",
                side_effect=[proc1, proc2],
            ) as popen:
                self.window._flush_pending_notifications()
                _wait_until(
                    self.app,
                    lambda: self.window._active_notifications.get(key) == 111,
                    message="initial single notification was not tracked",
                )
                first_args = popen.call_args_list[0][0][0]
                self.assertIn("wants to connect to example.com", first_args[-1])
                self.assertNotIn("-r", first_args)

                group.count = 3
                group.tokens = [1, 2, 3]
                fake.pending = [object(), object(), object()]
                self.window._flush_pending_notifications()
                _wait_until(
                    self.app,
                    lambda: self.window._active_notifications.get(key) == 222,
                    message="retry notification was not tracked",
                )
                second_args = popen.call_args_list[1][0][0]
                self.assertIn("-r", second_args)
                self.assertIn("111", second_args)
                self.assertIn("has tried 3 times", second_args[-1])
                first_finish.set()
                second_finish.set()
                _pump(self.app, 40)
        finally:
            self.window.controller = self.original_controller
            first_finish.set()
            second_finish.set()

    def test_debounce_timer_not_restarted_by_continuous_pending_changes(self):
        group = SimpleNamespace(group_key=("debounce",), tokens=[1], count=1)
        fake = SimpleNamespace(
            pending=[object()],
            pending_groups=lambda: [group],
            mask=False,
            resolver=SimpleNamespace(
                describe_connection=lambda conn, verbose=False: "example.com"
            ),
        )
        self.window.controller = fake
        orig_refresh = self.window._refresh_tray_and_title
        orig_telemetry = self.window._update_telemetry_labels
        self.window._refresh_tray_and_title = mock.Mock()
        self.window._update_telemetry_labels = mock.Mock()
        timer = self.window._pending_notification_timer
        timer.setInterval(300)
        fired = []
        timer.timeout.connect(lambda: fired.append(time.monotonic()))
        try:
            with mock.patch(
                "gatekeeper.gui.main_window.group_pending", return_value=[group]
            ):
                self.window._on_pending_changed([object()], [])
                self.assertTrue(timer.isActive())
                _pump(self.app, 60)
                remaining_before = timer.remainingTime()
                self.assertGreater(remaining_before, 100)
                self.window._on_pending_changed([object()], [])
                remaining_after = timer.remainingTime()
                # A restarted timer would jump back near the full 300ms.
                self.assertLess(remaining_after, remaining_before + 20)
                self.assertLess(remaining_after, 290)
                _wait_until(
                    self.app,
                    lambda: bool(fired),
                    timeout=1.5,
                    message="debounced notification flush did not fire",
                )
                self.assertFalse(timer.isActive())
        finally:
            timer.stop()
            self.window.controller = self.original_controller
            self.window._refresh_tray_and_title = orig_refresh
            self.window._update_telemetry_labels = orig_telemetry

    def test_mask_change_hides_toast_and_tray_fallback_never_leaks_destination(self):
        self.window.show_toast(
            "Firefox connected to secret.example.com", None, 10000
        )
        self.assertFalse(self.window.toast.isHidden())
        with mock.patch.object(self.window, "_close_notification_id"):
            self.window._on_mask_changed(True)
        self.assertTrue(self.window.toast.isHidden())
        self.assertEqual(self.window.mask_btn.text(), "Privacy mask: On")

        show = mock.Mock()
        self.window.tray.showMessage = show
        group = SimpleNamespace(
            group_key=("masked-group",),
            tokens=[1],
            count=1,
            representative=SimpleNamespace(
                connection=SimpleNamespace(
                    process_path="/usr/bin/firefox", process_args=[]
                )
            ),
        )
        fake = SimpleNamespace(
            pending=[object()],
            pending_groups=lambda: [group],
            mask=True,
            resolver=SimpleNamespace(
                describe_connection=lambda conn, verbose=False: "secret.example.com"
            ),
        )
        self.window.controller = fake
        try:
            with mock.patch(
                "gatekeeper.gui.main_window.QApplication.platformName",
                return_value="xcb",
            ), mock.patch(
                "gatekeeper.gui.main_window.shutil.which",
                side_effect=lambda name: (
                    f"/usr/bin/{name}" if name == "notify-send" else None
                ),
            ), mock.patch(
                "gatekeeper.gui.main_window.app_info",
                return_value=SimpleNamespace(name="Firefox"),
            ), mock.patch(
                "gatekeeper.gui.main_window.subprocess.Popen",
                side_effect=OSError("notify-send vanished"),
            ):
                self.window._notify_pending_groups([group], 1, 1)
                _wait_until(
                    self.app,
                    lambda: show.called,
                    message="tray fallback was not shown",
                )
            title, body = show.call_args[0][:2]
            self.assertEqual(title, _TRAY_FALLBACK_TITLE)
            self.assertEqual(body, _TRAY_FALLBACK_BODY)
            self.assertNotIn("secret.example.com", f"{title}\n{body}")
        finally:
            self.window.controller = self.original_controller

    def test_masked_single_notification_hides_app_details_and_destination(self):
        connection = SimpleNamespace(
            process_path="/usr/bin/python3",
            process_args=[b"/home/user/private-secret.py"],
            dst_host="secret.example.com",
        )
        group = SimpleNamespace(
            group_key=("masked-app",),
            tokens=[1],
            count=1,
            representative=SimpleNamespace(connection=connection),
        )
        fake = SimpleNamespace(
            pending=[object()],
            pending_groups=lambda: [group],
            mask=True,
            resolver=SimpleNamespace(
                describe_connection=lambda conn, verbose=False: "secret.example.com"
            ),
        )
        self.window.controller = fake
        try:
            with mock.patch(
                "gatekeeper.gui.main_window.QApplication.platformName",
                return_value="xcb",
            ), mock.patch(
                "gatekeeper.gui.main_window.shutil.which",
                side_effect=lambda name: (
                    f"/usr/bin/{name}" if name == "notify-send" else None
                ),
            ), mock.patch(
                "gatekeeper.gui.main_window.app_info",
                side_effect=AssertionError("app_info must not be called under mask"),
            ), mock.patch.object(
                self.window, "_spawn_notification"
            ) as spawn:
                self.window._notify_pending_groups([group], 1, 1)
                spawn.assert_called_once()
                args, _key = spawn.call_args[0][:2]
            body = args[-1]
            self.assertIn("Hidden app", body)
            self.assertIn("Hidden destination", body)
            self.assertNotIn("private-secret.py", body)
            self.assertNotIn("/usr/bin/python3", body)
            self.assertNotIn("secret.example.com", body)
            self.assertNotIn("Python", body)
        finally:
            self.window.controller = self.original_controller

    def test_toggling_mask_reissues_notification_without_app_details(self):
        key = ("toggle-mask",)
        connection = SimpleNamespace(
            process_path="/usr/bin/java",
            process_args=["-jar", "/opt/secret-app.jar"],
            dst_host="secret.example.com",
        )
        group = SimpleNamespace(
            group_key=key,
            tokens=[1],
            count=1,
            representative=SimpleNamespace(connection=connection),
        )
        fake = SimpleNamespace(
            pending=[object()],
            missed=[],
            pending_groups=lambda: [group],
            mask=False,
            resolver=SimpleNamespace(
                describe_connection=lambda conn, verbose=False: "secret.example.com"
            ),
        )
        self.window.controller = fake
        self.window._notified_groups = {key}
        self.window._active_notifications[key] = 77
        self.window._notification_generations[key] = 5
        self.window._notification_signatures[key] = ("old",)
        fake.mask = True
        try:
            with mock.patch.object(
                self.window, "_close_notification_id"
            ), mock.patch(
                "gatekeeper.gui.main_window.QApplication.platformName",
                return_value="xcb",
            ), mock.patch(
                "gatekeeper.gui.main_window.shutil.which",
                side_effect=lambda name: (
                    "/usr/bin/notify-send" if name == "notify-send" else None
                ),
            ), mock.patch(
                "gatekeeper.gui.main_window.group_pending",
                return_value=[group],
            ), mock.patch(
                "gatekeeper.gui.main_window.app_info",
                side_effect=AssertionError("app_info must not be called under mask"),
            ), mock.patch.object(
                self.window, "_spawn_notification"
            ) as spawn:
                self.window._on_mask_changed(True)
                self.window._pending_notification_timer.stop()
                self.window._flush_pending_notifications()
                spawn.assert_called_once()
                args, _key = spawn.call_args[0][:2]
            body = args[-1]
            self.assertIn("Hidden app", body)
            self.assertIn("Hidden destination", body)
            self.assertNotIn("secret-app.jar", body)
            self.assertNotIn("/opt/secret-app.jar", body)
            self.assertNotIn("secret.example.com", body)
        finally:
            self.window.controller = self.original_controller

    def test_late_id_for_resolved_group_is_closed_immediately(self):
        id_event = threading.Event()
        finish_event = threading.Event()
        proc = _FakeProcess("4242\n", id_event, finish_event)
        closed = []
        with mock.patch(
            "gatekeeper.gui.main_window.subprocess.Popen", return_value=proc
        ), mock.patch.object(
            self.window, "_close_notification_id", side_effect=closed.append
        ):
            self.window._spawn_notification(
                ["notify-send", "--", "title", "body"], ("group",)
            )
            # The group resolves before notify-send prints its notification id.
            self.window._close_stale_notifications(set())
            id_event.set()
            _wait_until(
                self.app,
                lambda: 4242 in closed,
                message="late notification id was not closed",
            )
            self.assertEqual(self.window._active_notifications, {})
            self.assertNotIn(("group",), self.window._notification_generations)
            finish_event.set()
            _pump(self.app, 30)
        self.assertFalse(self.window._active_notifications.get(("group",)))

    def test_existing_notification_is_replaced_in_place(self):
        id_event = threading.Event()
        id_event.set()
        finish_event = threading.Event()
        proc = _FakeProcess("555\n", id_event, finish_event)
        key = ("same-group",)
        self.window._active_notifications[key] = 123
        closed = []
        with mock.patch(
            "gatekeeper.gui.main_window.subprocess.Popen", return_value=proc
        ) as popen, mock.patch.object(
            self.window, "_close_notification_id", side_effect=closed.append
        ):
            self.window._spawn_notification(
                ["notify-send", "--", "title", "body"], key
            )
            _wait_until(
                self.app,
                lambda: self.window._active_notifications.get(key) == 555,
                message="replacement notification id was not recorded",
            )
            called = popen.call_args[0][0]
            self.assertEqual(called[:3], ["notify-send", "-r", "123"])
            self.assertIn("--", called)
            self.assertNotIn(123, closed)
            finish_event.set()
            _pump(self.app, 40)
            self.assertNotIn(key, self.window._active_notifications)

    def test_multiple_groups_use_one_summary_notification(self):
        groups = [
            SimpleNamespace(
                group_key=("a",), tokens=[1], count=1,
                representative=SimpleNamespace(connection=None),
            ),
            SimpleNamespace(
                group_key=("b",), tokens=[2], count=1,
                representative=SimpleNamespace(connection=None),
            ),
        ]
        with mock.patch(
            "gatekeeper.gui.main_window.QApplication.platformName",
            return_value="xcb",
        ), mock.patch(
            "gatekeeper.gui.main_window.shutil.which",
            side_effect=lambda name: (
                f"/usr/bin/{name}"
                if name in ("notify-send", "stdbuf")
                else None
            ),
        ), mock.patch.object(self.window, "_spawn_notification") as spawn:
            self.window._notify_pending_groups(groups, 2, 2)
            spawn.assert_called_once()
            args, key = spawn.call_args[0][:2]
            self.assertEqual(key, _SUMMARY_NOTIFICATION_KEY)
            self.assertIn("2 decisions are waiting", args[-1])
            self.assertTrue(str(args[-2]).startswith("Gatekeeper"))

    def test_old_worker_cannot_overwrite_newer_id_for_same_group(self):
        first_id = threading.Event()
        first_finish = threading.Event()
        proc1 = _FakeProcess("101\n", first_id, first_finish)
        second_id = threading.Event()
        second_id.set()
        second_finish = threading.Event()
        proc2 = _FakeProcess("202\n", second_id, second_finish)
        closed = []
        with mock.patch(
            "gatekeeper.gui.main_window.subprocess.Popen",
            side_effect=[proc1, proc2],
        ), mock.patch.object(
            self.window, "_close_notification_id", side_effect=closed.append
        ):
            key = ("same-group",)
            self.window._spawn_notification(
                ["notify-send", "--", "title", "body"], key
            )
            self.window._spawn_notification(
                ["notify-send", "--", "title", "body"], key
            )
            _wait_until(
                self.app,
                lambda: self.window._active_notifications.get(key) == 202,
                message="newer notification id was not recorded",
            )
            first_id.set()
            _wait_until(
                self.app,
                lambda: 101 in closed,
                message="superseded notification id was not closed",
            )
            self.assertEqual(self.window._active_notifications.get(key), 202)
            first_finish.set()
            _pump(self.app, 30)
            self.assertEqual(self.window._active_notifications.get(key), 202)
            second_finish.set()
            _pump(self.app, 30)
        self.assertEqual(self.window._active_notifications.get(key), None)

    def test_notification_click_validation_and_summary_queue(self):
        self.window.open_window = mock.Mock()
        self.window.activity_page.open_decision_dialog = mock.Mock()
        fake = SimpleNamespace(
            pending_groups=lambda: [
                SimpleNamespace(group_key=("live",)),
                SimpleNamespace(group_key=("other",)),
            ]
        )
        self.window.controller = fake
        try:
            # Stale action click: focus Activity only, never another group.
            self.window._on_notification_activated(("resolved",))
            self.assertTrue(self.window.open_window.called)
            self.assertEqual(
                self.window.open_window.call_args.kwargs.get("go_activity"), True
            )
            self.assertFalse(self.window.activity_page.open_decision_dialog.called)

            # Multi-group summary opens the waiting queue, not group #1's dialog.
            self.window.open_window.reset_mock()
            self.window._on_notification_activated(_SUMMARY_NOTIFICATION_KEY)
            self.assertTrue(self.window.open_window.called)
            self.assertFalse(self.window.activity_page.open_decision_dialog.called)

            # A still-live group opens its own dialog.
            self.window._on_notification_activated(("live",))
            self.window.activity_page.open_decision_dialog.assert_called_once_with(
                ("live",)
            )
        finally:
            self.window.controller = self.original_controller

    def test_summary_close_frees_remaining_groups_for_renotification(self):
        key_a, key_b = ("a",), ("b",)
        self.window._notified_groups = {key_a, key_b}
        self.window._summary_group_keys = {key_a, key_b}
        self.window._notification_generations[_SUMMARY_NOTIFICATION_KEY] = 7
        self.window._active_notifications[_SUMMARY_NOTIFICATION_KEY] = 88
        closed = []
        with mock.patch.object(
            self.window, "_close_notification_id", side_effect=closed.append
        ):
            self.window._close_stale_notifications({key_b})
            _wait_until(self.app, lambda: 88 in closed)
        self.assertNotIn(
            _SUMMARY_NOTIFICATION_KEY, self.window._notification_generations
        )
        self.assertNotIn(_SUMMARY_NOTIFICATION_KEY, self.window._active_notifications)
        self.assertNotIn(key_b, self.window._notified_groups)

    def test_close_notification_falls_back_when_gdbus_fails(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd[0])
            return SimpleNamespace(returncode=1 if cmd[0] == "gdbus" else 0)

        with mock.patch(
            "gatekeeper.gui.main_window.shutil.which",
            side_effect=lambda name: f"/usr/bin/{name}",
        ), mock.patch(
            "gatekeeper.gui.main_window.subprocess.run", side_effect=fake_run
        ):
            self.window._close_notification_id(77)
        self.assertEqual(calls[:2], ["gdbus", "dbus-send"])

    def test_mask_change_closes_active_notifications(self):
        key = ("masked",)
        self.window._active_notifications[key] = 55
        self.window._notification_generations[key] = 3
        closed = []
        with mock.patch.object(
            self.window, "_close_notification_id", side_effect=closed.append
        ):
            self.window._on_mask_changed(True)
            _wait_until(self.app, lambda: 55 in closed)
        self.assertNotIn(key, self.window._active_notifications)
        self.assertEqual(self.window.mask_btn.text(), "Privacy mask: On")

    # -- bypass ------------------------------------------------------------

    def test_bypass_sets_interception_first_then_releases_snapshot_tokens(self):
        fake = _FakeBypassController()
        toasts = []
        self.window.controller = fake
        try:
            self.window._status = {"connected": True, "firewall_running": True}
            self.window._on_status_changed(self.window._status)
            self.window.show_toast = lambda text, undo_callback=None, duration_ms=10000: toasts.append(text)

            self.window._set_bypass(True)
            self.assertEqual(fake.events, [("interception", False)])
            self.assertFalse(self.window.bypass_action.isEnabled())
            self.assertFalse(self.window.tray_bypass_action.isEnabled())
            self.assertIsNotNone(fake.callback)

            # A new pending group arrives during the async transition.
            fake.groups.append(
                SimpleNamespace(group_key=("g3",), tokens=[4], count=1)
            )
            fake.callback(OperationResult(True))

            self.assertEqual(fake.events[0], ("interception", False))
            resolve_events = [e for e in fake.events if e[0] == "resolve"]
            self.assertEqual([e[1] for e in resolve_events], [(1, 2), (3,)])
            released = [t for e in resolve_events for t in e[1]]
            self.assertNotIn(4, released)
            self.assertTrue(any("3 waiting connections allowed once" in t for t in toasts))
            self.assertTrue(any("1 new waiting connection" in t for t in toasts))
            self.assertTrue(self.window.bypass_action.isEnabled())
            self.assertEqual(self.window.bypass_action.text(), "Restore protection")
            self.assertEqual(
                self.window.windowTitle(), "Gatekeeper — Bypassed — not checking"
            )
        finally:
            self.window.controller = self.original_controller

    def test_bypass_scopes_primary_peer_and_counts_only_resolved_tokens(self):
        class PrimaryOnlyController(_FakeBypassController):
            def __init__(self):
                super().__init__()
                self.groups = [
                    SimpleNamespace(
                        group_key=("primary",),
                        tokens=[1, 2],
                        count=2,
                        representative=SimpleNamespace(peer="unix:primary"),
                    ),
                    SimpleNamespace(
                        group_key=("other",),
                        tokens=[5],
                        count=1,
                        representative=SimpleNamespace(peer="unix:other"),
                    ),
                ]
                self.service = SimpleNamespace(
                    primary_peer=lambda: "unix:primary"
                )
                self.resolve_calls = []

            def resolve_pending(
                self, tokens, action, duration, scope="app", ignore_stale=False
            ):
                self.resolve_calls.append((tuple(tokens), ignore_stale))
                self.events.append(
                    ("resolve", tuple(tokens), action, duration, scope)
                )
                live = [t for t in tokens if t == 1]
                for group in self.groups:
                    if group.group_key == ("primary",):
                        group.tokens = [t for t in group.tokens if t in live]
                        group.count = len(group.tokens)
                self.groups = [g for g in self.groups if g.tokens]
                result = OperationResult(True)
                result.resolved_tokens = len(live)
                return result

        fake = PrimaryOnlyController()
        toasts = []
        self.window.controller = fake
        try:
            self.window._status = {"connected": True, "firewall_running": True}
            self.window._on_status_changed(self.window._status)
            self.window.show_toast = (
                lambda text, undo_callback=None, duration_ms=10000: toasts.append(text)
            )
            self.window._set_bypass(True)
            fake.callback(OperationResult(True))
        finally:
            self.window.controller = self.original_controller

        self.assertEqual(fake.resolve_calls, [((1, 2), True)])
        self.assertEqual(
            [e for e in fake.events if e[0] == "resolve"],
            [("resolve", (1, 2), "allow", "once", "app")],
        )
        remaining = {g.group_key: g.tokens for g in fake.groups}
        self.assertEqual(remaining, {("primary",): [1], ("other",): [5]})
        joined = " ".join(toasts)
        self.assertIn("1 waiting connection allowed once", joined)
        self.assertNotIn("new waiting connection", joined)

    def test_bypass_failure_does_not_release_pending(self):
        fake = _FakeBypassController()
        toasts = []
        self.window.controller = fake
        try:
            self.window._status = {"connected": True, "firewall_running": True}
            self.window._on_status_changed(self.window._status)
            self.window.show_toast = lambda text, undo_callback=None, duration_ms=10000: toasts.append(text)
            self.window._set_bypass(True)
            fake.callback(OperationResult(False, "interception refused"))
            self.assertEqual(
                [e for e in fake.events if e[0] == "resolve"], []
            )
            self.assertTrue(
                any(
                    "Couldn't bypass Gatekeeper: interception refused" in t
                    for t in toasts
                )
            )
            self.assertTrue(self.window.bypass_action.isEnabled())
            self.assertNotEqual(self.window.bypass_action.text(), "Restore protection")
        finally:
            self.window.controller = self.original_controller

    def test_status_ui_distinguishes_bypassed_from_disconnected(self):
        self.window._on_status_changed(
            {"connected": True, "firewall_running": False}
        )
        self.assertEqual(
            self.window.windowTitle(), "Gatekeeper — Bypassed — not checking"
        )
        self.assertEqual(self.window.protection_pill.text(), "Bypassed — not checking")
        self.assertEqual(self.window.protection_pill.objectName(), "StatusPillWarn")
        self.assertEqual(
            self.window.sidebar_status.text(), "Bypassed — not checking apps"
        )
        self.assertEqual(self.window.sidebar_status.objectName(), "StatusPillWarn")
        self.assertEqual(
            self.window.tray_status_action.text(), "Bypassed — not checking"
        )
        self.assertEqual(
            self.window.tray_bypass_action.text(), "Restore protection"
        )
        self.assertTrue(self.window.bypass_action.isEnabled())

        self.window._on_status_changed(
            {"connected": False, "firewall_running": False}
        )
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Protection off")
        self.assertEqual(self.window.protection_pill.text(), "Protection off")
        self.assertEqual(self.window.protection_pill.objectName(), "StatusPillOff")
        self.assertEqual(
            self.window.sidebar_status.text(), "Protection off — not connected"
        )
        self.assertEqual(
            self.window.tray_status_action.text(), "Protection off — not connected"
        )
        self.assertFalse(self.window.bypass_action.isEnabled())
        self.assertFalse(self.window.tray_bypass_action.isEnabled())


if __name__ == "__main__":
    unittest.main()
