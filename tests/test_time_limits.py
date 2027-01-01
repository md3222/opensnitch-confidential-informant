"""OpenSnitch's own answer deadline, the timed bypass and service restart."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import grpc  # noqa: E402

from gatekeeper.daemon_server import (  # noqa: E402
    GatekeeperServer,
    GatekeeperService,
    OperationResult,
    _context_deadline,
)
from gatekeeper.gui import main_window as mw  # noqa: E402
from gatekeeper.gui.widgets import format_time_left  # noqa: E402
from gatekeeper.proto_bridge import ui_pb2, ui_pb2_grpc  # noqa: E402
from tests import test_main_window_fixes as fixture  # noqa: E402

ON = {"connected": True, "firewall_running": True}
BYPASSED = {"connected": True, "firewall_running": False}
OFFLINE = {"connected": False, "firewall_running": False}


class DeadlineTests(unittest.TestCase):
    def test_context_deadline_handles_missing_and_absurd_values(self):
        ctx = lambda value: SimpleNamespace(time_remaining=lambda: value)  # noqa: E731
        self.assertEqual(_context_deadline(ctx(120.0), 1000.0), 1120.0)
        self.assertIsNone(_context_deadline(ctx(None), 1000.0))
        self.assertIsNone(_context_deadline(ctx(9.2e18), 1000.0))
        self.assertIsNone(_context_deadline(object(), 1000.0))

    def _ask(self, *, cancel: bool):
        with tempfile.TemporaryDirectory(prefix="gk-deadline-") as tmp:
            uri = f"unix://{tmp}/ui.sock"
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": tmp}):
                server = GatekeeperServer(uri).start()
            try:
                with grpc.insecure_channel(uri) as channel:
                    stub = ui_pb2_grpc.UIStub(channel)
                    call = stub.AskRule.future(
                        ui_pb2.Connection(
                            process_path="/usr/bin/example",
                            dst_host="example.com",
                            dst_ip="192.0.2.1",
                            dst_port=443,
                            protocol="tcp",
                        ),
                        timeout=30 if cancel else 1.5,
                    )
                    end = time.monotonic() + 5
                    while not server.service.pending_count():
                        self.assertLess(time.monotonic(), end)
                        time.sleep(0.01)
                    info = server.service.pending_snapshot()[0]
                    self.assertIsNotNone(info.deadline)
                    self.assertLess(
                        abs(info.deadline - time.time() - (30 if cancel else 1.5)), 1.0
                    )
                    if cancel:
                        call.cancel()
                    else:
                        with self.assertRaises(grpc.RpcError):
                            call.result()
                    while not server.service.get_missed():
                        self.assertLess(time.monotonic(), end)
                        time.sleep(0.01)
                    self.assertEqual(server.service.pending_count(), 0)
                    return server.service.get_missed()[0]
            finally:
                server.stop()

    def test_real_rpc_deadline_marks_request_expired(self):
        self.assertTrue(self._ask(cancel=False).expired)

    def test_early_cancel_is_not_reported_as_expired(self):
        self.assertFalse(self._ask(cancel=True).expired)

    def test_default_action_is_read_from_daemon_config(self):
        service = GatekeeperService()
        for raw, want in (
            (json.dumps({"DefaultAction": "reject"}), "reject"),
            (json.dumps({"DefaultAction": "allow"}), "allow"),
            (json.dumps({"DefaultAction": "nonsense"}), ""),
            ("not json", ""),
            ("[]", ""),
            ("", ""),
        ):
            with mock.patch.object(
                service, "primary_status", return_value={"config": raw}
            ):
                self.assertEqual(service.default_action(), want, raw)

    def test_countdown_text_names_the_real_outcome(self):
        blocked = SimpleNamespace(unanswered_outcome="blocked")
        self.assertEqual(
            format_time_left(1095.0, blocked, 1000.0),
            "blocked in 1:35 if you don't answer",
        )
        self.assertTrue(
            format_time_left(
                1095.0, SimpleNamespace(unanswered_outcome="allowed"), 1000.0
            ).startswith("allowed in")
        )
        self.assertIn("0:00", format_time_left(900.0, blocked, 1000.0))
        self.assertEqual(format_time_left(None, blocked, 1000.0), "")


class ServiceUnitTests(unittest.TestCase):
    def _unit(self, loaded):
        def run(cmd, **_kwargs):
            name = cmd[-1].removesuffix(".service")
            return SimpleNamespace(
                stdout="loaded\n" if name in loaded else "not-found\n"
            )

        with mock.patch.object(mw.subprocess, "run", side_effect=run):
            return mw.opensnitch_service_unit()

    def test_unit_name_detection(self):
        self.assertEqual(self._unit({"opensnitch"}), "opensnitch")
        self.assertEqual(self._unit({"opensnitchd"}), "opensnitchd")
        self.assertEqual(self._unit(set()), "opensnitch")


class WindowTimeLimitTests(unittest.TestCase):
    # Reuse the hermetic window fixture without re-running its tests.
    setUpClass = classmethod(fixture.MainWindowFixTests.setUpClass.__func__)
    setUp = fixture.MainWindowFixTests.setUp
    tearDown = fixture.MainWindowFixTests.tearDown

    def _start_timed(self):
        self.toasts = []
        self.calls = []
        self.window.show_toast = (
            lambda text, undo_callback=None, duration_ms=0: self.toasts.append(text)
        )

        def set_interception(enabled, callback=None):
            self.calls.append(enabled)
            self.callback = callback

        patcher = mock.patch.object(
            self.controller, "set_interception_async", set_interception
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.clock = 1000.0
        clock = mock.patch.object(mw, "_bypass_clock", lambda: self.clock)
        clock.start()
        self.addCleanup(clock.stop)
        self.window._on_status_changed(ON)
        self.assertTrue(self.window.timed_bypass_action.isVisible())
        self.window.timed_bypass_action.trigger()
        self.assertIsNone(self.window._bypass_deadline)  # not before it worked
        self.callback(OperationResult(True))

    def test_timed_bypass_counts_down_and_restores(self):
        self._start_timed()
        self.assertEqual(self.calls, [False])
        self.assertEqual(self.window._bypass_deadline, 1900.0)
        self.assertFalse(self.window.timed_bypass_action.isVisible())
        self.assertEqual(self.window.protection_pill.text(), "Bypassed · 15:00 left")
        self.assertTrue(any("for 15 minutes" in t for t in self.toasts))
        self.clock = 1899.0
        self.window._on_bypass_tick()
        self.assertEqual(self.calls, [False])
        self.clock = 1900.0
        self.window._on_bypass_tick()
        self.assertEqual(self.calls, [False, True])
        self.callback(OperationResult(True))
        self.assertIsNone(self.window._bypass_deadline)
        self.assertFalse(self.window._bypass_timer.isActive())

    def test_failed_restore_is_retried(self):
        self._start_timed()
        self.clock = 1900.0
        self.window._on_bypass_tick()
        self.callback(OperationResult(False, "nope"))
        self.assertIsNotNone(self.window._bypass_deadline)
        self.window._on_bypass_tick()
        self.assertEqual(self.calls, [False, True])
        self.clock += mw._BYPASS_RETRY_SECONDS
        self.window._on_bypass_tick()
        self.assertEqual(self.calls, [False, True, True])

    def test_disconnect_keeps_deadline_and_restores_after_reconnect(self):
        self._start_timed()
        self.window._on_status_changed(OFFLINE)
        self.clock = 2000.0
        with mock.patch.object(self.window, "restart_protection") as restart:
            self.window._on_bypass_tick()
            restart.assert_not_called()
        self.assertEqual(self.calls, [False])
        self.window._on_status_changed(BYPASSED)
        self.window._on_bypass_tick()
        self.assertEqual(self.calls, [False, True])

    def test_manual_restore_cancels_timer_and_plain_bypass_has_none(self):
        self._start_timed()
        self.window._on_status_changed(ON)
        self.assertIsNone(self.window._bypass_deadline)
        self.window._set_bypass(True)
        self.callback(OperationResult(True))
        self.assertIsNone(self.window._bypass_deadline)
        self.assertEqual(
            self.window.protection_pill.text(), "Bypassed — not checking"
        )

    def test_failed_bypass_starts_no_timer(self):
        self._start_timed()
        self.window._on_status_changed(ON)
        self.window.timed_bypass_action.trigger()
        self.callback(OperationResult(False, "refused"))
        self.assertIsNone(self.window._bypass_deadline)

    def test_quit_restores_protection_or_asks(self):
        self._start_timed()
        with mock.patch.object(
            self.service, "set_interception", return_value=OperationResult(False, "x")
        ), mock.patch.object(self.window, "_exec_box", return_value=None) as box:
            self.window.request_quit()
            box.assert_called_once()
            self.assertFalse(self.window._force_quit)
        with mock.patch.object(
            self.service, "set_interception", return_value=OperationResult(True)
        ) as restore:
            self.assertTrue(self.window.end_timed_bypass_now())
            restore.assert_called_once_with(True)
            self.assertTrue(self.window.end_timed_bypass_now())
            restore.assert_called_once()

    def test_expired_request_is_reported_once_without_names(self):
        self.window.show_toast = mock.Mock()
        item = SimpleNamespace(token=7, expired=True)
        other = SimpleNamespace(token=8, expired=False)
        with mock.patch.object(
            self.service, "default_action", return_value="reject"
        ), mock.patch.object(self.window.tray, "showMessage") as tray:
            self.window._report_expired([item, other])
            self.window._report_expired([item, other])
            tray.assert_called_once()
        self.window.show_toast.assert_called_once()
        self.assertTrue(
            self.window.show_toast.call_args.args[0].startswith(
                "1 connection was blocked because nobody answered"
            )
        )

    def test_restart_uses_detected_unit_and_reports_failure(self):
        self.window._status = dict(OFFLINE)
        toasts = []
        self.window.show_toast = lambda text, *_a, **_k: toasts.append(text)
        proc = SimpleNamespace(poll=lambda: 5)
        with mock.patch.object(mw.os.path, "isdir", return_value=True), mock.patch.object(
            mw.shutil, "which", return_value="/usr/bin/x"
        ), mock.patch.object(
            mw, "opensnitch_service_unit", return_value="opensnitch"
        ), mock.patch.object(
            self.window, "_exec_box", side_effect=lambda box: box.buttons()[0]
            if box.buttonRole(box.buttons()[0]) == box.AcceptRole
            else box.buttons()[1],
        ), mock.patch.object(mw.subprocess, "Popen", return_value=proc) as popen:
            self.window.restart_protection()
        self.assertEqual(
            popen.call_args.args[0], ["pkexec", "systemctl", "restart", "opensnitch"]
        )
        fixture._wait_until(self.app, lambda: any("could not be restarted" in t for t in toasts))


if __name__ == "__main__":
    unittest.main()
