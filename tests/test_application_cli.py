"""Tests for Gatekeeper CLI validation, Qt args and startup behavior."""

from __future__ import annotations

import contextlib
import io
import os
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from gatekeeper.daemon_server import AlreadyRunningError  # noqa: E402
from gatekeeper.gui import application  # noqa: E402


class IntervalValidationTests(unittest.TestCase):
    def test_interval_accepts_valid_range(self):
        parser = application.build_parser()
        self.assertEqual(parser.parse_args([]).interval, 1.0)
        self.assertEqual(
            parser.parse_args(["--interval", "0.25"]).interval, 0.25
        )
        self.assertEqual(
            parser.parse_args(["--interval", "3600"]).interval, 3600.0
        )
        self.assertEqual(
            parser.parse_args(["--interval", "12.5"]).interval, 12.5
        )

    def test_interval_rejects_huge_nonfinite_and_tiny_values(self):
        parser = application.build_parser()
        for value in ("1e308", "1e30", "inf", "-inf", "nan", "-1", "0", "0.1"):
            with self.subTest(value=value):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as raised:
                        parser.parse_args(["--interval", value])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--interval", err.getvalue())


class QtArgumentTests(unittest.TestCase):
    def test_split_qt_args_separates_qt_and_gatekeeper_options(self):
        qt_args, app_args = application._split_qt_args(
            [
                "-platform",
                "offscreen",
                "--background",
                "-style",
                "Fusion",
                "--interval",
                "2",
                "-stylesheet=/tmp/my style.qss",
                "-reverse",
                "--no-whois",
            ]
        )
        self.assertEqual(
            qt_args,
            [
                "-platform",
                "offscreen",
                "-style",
                "Fusion",
                "-stylesheet=/tmp/my style.qss",
                "-reverse",
            ],
        )
        self.assertEqual(
            app_args,
            ["--background", "--interval", "2", "--no-whois"],
        )

    def test_split_qt_args_preserves_gatekeeper_options(self):
        qt_args, app_args = application._split_qt_args(
            ["--socket", "unix:///tmp/x", "--debug", "--interval", "1.5"]
        )
        self.assertEqual(qt_args, [])
        self.assertEqual(
            app_args,
            ["--socket", "unix:///tmp/x", "--debug", "--interval", "1.5"],
        )

    def test_split_qt_args_supports_double_dash_flag_aliases(self):
        qt_args, app_args = application._split_qt_args(
            [
                "--reverse",
                "--debug",
                "--widgetcount",
                "--widgetcount=1",
                "--nograb",
                "--dograb",
                "--sync",
                "--no-debug",
                "--help",
                "--version",
            ]
        )
        self.assertEqual(
            qt_args,
            [
                "--reverse",
                "--widgetcount",
                "--widgetcount=1",
                "--nograb",
                "--dograb",
                "--sync",
                "--no-debug",
            ],
        )
        self.assertEqual(
            app_args,
            ["--debug", "--help", "--version"],
        )

    def test_split_qt_args_supports_double_dash_value_options(self):
        qt_args, app_args = application._split_qt_args(
            [
                "--style",
                "Fusion",
                "--style=Fusion",
                "--stylesheet=/tmp/theme.qss",
                "--display",
                ":1",
                "--geometry",
                "1024x768",
                "--platform",
                "offscreen",
                "--background",
                "--debug",
                "--unknown-option",
                "keep",
                "--interval",
                "2",
            ]
        )
        self.assertEqual(
            qt_args,
            [
                "--style",
                "Fusion",
                "--style=Fusion",
                "--stylesheet=/tmp/theme.qss",
                "--display",
                ":1",
                "--geometry",
                "1024x768",
                "--platform",
                "offscreen",
            ],
        )
        self.assertEqual(
            app_args,
            [
                "--background",
                "--debug",
                "--unknown-option",
                "keep",
                "--interval",
                "2",
            ],
        )


class AlreadyRunningMessageTests(unittest.TestCase):
    def test_gatekeeper_lock_message_mentions_tray(self):
        title, message = application._already_running_message(
            AlreadyRunningError(
                "Gatekeeper is already running for this socket (/tmp/x)."
            )
        )
        self.assertIn("already running", message.lower())
        self.assertIn("tray", message.lower())
        self.assertIn("Gatekeeper", title)

    def test_foreign_socket_message_includes_detail_without_claiming_gatekeeper(self):
        detail = "Another firewall UI is already listening on /tmp/osui.sock."
        title, message = application._already_running_message(
            AlreadyRunningError(detail)
        )
        combined = f"{title}\n{message}"
        self.assertIn(detail, message)
        self.assertNotIn("gatekeeper is already running", combined.lower())
        self.assertIn("another firewall ui", combined.lower())
        self.assertIn("--socket", message)


class _FakeSignal:
    def connect(self, *_args, **_kwargs):
        pass


class _FakeTimer:
    def __init__(self, *_args, **_kwargs):
        self.timeout = _FakeSignal()

    def setInterval(self, *_args, **_kwargs):
        pass

    def start(self, *_args, **_kwargs):
        pass


class _FakeApp:
    instances = []

    def __init__(self, argv):
        self.argv = list(argv)
        self.aboutToQuit = _FakeSignal()
        type(self).instances.append(self)

    @staticmethod
    def setAttribute(*_args, **_kwargs):
        pass

    @staticmethod
    def platformName():
        return "offscreen"

    def setApplicationName(self, *_args):
        pass

    def setOrganizationName(self, *_args):
        pass

    def setApplicationVersion(self, *_args):
        pass

    def setDesktopFileName(self, *_args):
        pass

    def setQuitOnLastWindowClosed(self, *_args):
        pass

    def exec_(self):
        return 0


class _FakeWindow:
    def __init__(self, controller, app, socket_uri):
        self.controller = controller
        self.app = app
        self.socket_uri = socket_uri
        self.calls = []

    def show(self):
        self.calls.append("show")

    def maybe_show_welcome(self):
        self.calls.append("welcome")

    def request_quit(self):
        pass

    def shutdown(self):
        pass


class StartupBehaviorTests(unittest.TestCase):
    def _run_main(self, argv, *, tray_available: bool, start_error=None):
        _FakeApp.instances.clear()
        created_windows = []

        def make_window(controller, app, socket_uri):
            window = _FakeWindow(controller, app, socket_uri)
            created_windows.append(window)
            return window

        fake_server = mock.MagicMock()
        fake_server.service = object()
        if start_error is not None:
            fake_server.start.side_effect = start_error
        fake_controller = mock.MagicMock()
        fake_bridge = mock.MagicMock()
        with mock.patch.object(application, "QApplication", _FakeApp), \
                mock.patch.object(application, "QSettings", mock.MagicMock()), \
                mock.patch.object(application, "CoreBridge", return_value=fake_bridge), \
                mock.patch.object(application, "GatekeeperServer", return_value=fake_server), \
                mock.patch.object(application, "GatekeeperController", return_value=fake_controller), \
                mock.patch.object(application, "MainWindow", side_effect=make_window), \
                mock.patch.object(application, "apply_theme"), \
                mock.patch.object(application, "QTimer", _FakeTimer), \
                mock.patch.object(application.signal, "signal"), \
                mock.patch.object(
                    application.QtWidgets.QSystemTrayIcon,
                    "isSystemTrayAvailable",
                    return_value=tray_available,
                ), \
                mock.patch("os.umask", return_value=0o022):
            code = application.main(argv)
        return code, created_windows, fake_controller

    def test_background_without_tray_shows_window_and_warns(self):
        with self.assertLogs(
            "gatekeeper.ui.application", level="WARNING"
        ) as logs:
            code, windows, controller = self._run_main(
                ["--background"], tray_available=False
            )
        self.assertEqual(code, 0)
        self.assertEqual(len(windows), 1)
        self.assertIn("show", windows[0].calls)
        self.assertTrue(
            any("tray" in line.lower() for line in logs.output),
            msg=f"missing tray warning in {logs.output}",
        )
        controller.shutdown.assert_called()

    def test_background_with_tray_stays_hidden(self):
        code, windows, _controller = self._run_main(
            ["--background", "-platform", "offscreen"],
            tray_available=True,
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(windows), 1)
        self.assertNotIn("show", windows[0].calls)
        self.assertNotIn("welcome", windows[0].calls)
        self.assertEqual(_FakeApp.instances[-1].argv[1:], ["-platform", "offscreen"])

    def test_foreground_always_shows_window(self):
        code, windows, _controller = self._run_main([], tray_available=False)
        self.assertEqual(code, 0)
        self.assertEqual(len(windows), 1)
        self.assertIn("show", windows[0].calls)
        self.assertIn("welcome", windows[0].calls)

    def test_double_dash_style_is_forwarded_to_qapplication(self):
        code, _windows, _controller = self._run_main(
            ["--style", "Fusion", "--style=Fusion", "--background"],
            tray_available=True,
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            _FakeApp.instances[-1].argv[1:],
            ["--style", "Fusion", "--style=Fusion"],
        )

    def test_already_running_gatekeeper_lock_exits_zero(self):
        error = AlreadyRunningError(
            "Gatekeeper is already running for this socket (/tmp/x)."
        )
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code, windows, controller = self._run_main(
                [], tray_available=False, start_error=error
            )
        self.assertEqual(code, 0)
        self.assertEqual(windows, [])
        controller.shutdown.assert_called()
        self.assertIn("Gatekeeper is already running", err.getvalue())

    def test_foreign_firewall_ui_socket_exits_nonzero(self):
        detail = "Another firewall UI is already listening on /tmp/osui.sock."
        with contextlib.redirect_stderr(io.StringIO()) as err:
            code, windows, controller = self._run_main(
                [], tray_available=False, start_error=AlreadyRunningError(detail)
            )
        self.assertEqual(code, 1)
        self.assertEqual(windows, [])
        controller.shutdown.assert_called()
        self.assertIn(detail, err.getvalue())
        self.assertIn("Another firewall UI", err.getvalue())


if __name__ == "__main__":
    unittest.main()
