"""Offscreen GUI integration tests for Gatekeeper."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5 import QtCore, QtWidgets
from PyQt5.QtCore import QSettings

from gatekeeper.daemon_server import GatekeeperServer
from gatekeeper.gui import favicons
from gatekeeper.gui import netwatch_model as nm
from gatekeeper.gui.controller import CoreBridge, GatekeeperController
from gatekeeper.gui.main_window import MainWindow
from gatekeeper.gui.theme import apply_theme
from gatekeeper.gui.pages import PROMPT_HOLD_MS  # noqa: E402
from gatekeeper.gui.widgets import AdvancedDialog, AppCard, WelcomeDialog
from gatekeeper.proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_UNTIL_RESTART,
    OPERAND_DEST_IP,
    OPERAND_PROCESS_PATH,
    clone,
    ui_pb2,
)
from gatekeeper.rules import flatten_operators
from gatekeeper.services import SERVICE_BY_KEY, build_service_block_rule
from tools.mock_daemon import MockDaemon, make_connection


def _pump(app, ms: float = 80.0) -> None:
    end = time.monotonic() + ms / 1000.0
    while time.monotonic() < end:
        app.processEvents()
        time.sleep(0.008)


def _wait_until(app, predicate, timeout: float = 5.0, message: str = "") -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        try:
            if predicate():
                return
        except Exception:
            pass
        time.sleep(0.015)
    app.processEvents()
    raise AssertionError(message or "condition not met before timeout")


def _make_view(
    *,
    key_suffix: str,
    app_path: str,
    app_name: str,
    direction: str = "Sending",
    inbound: bool = False,
    listening: bool = False,
    remote_host: str = "93.184.216.34",
    remote_port: int = 443,
    local_port: int = 51000,
    proto: str = "tcp",
    state: str = "ESTAB",
    process_pid: int = 4242,
    destination: nm.DestinationInfo | None = None,
    service_label: str = "HTTPS",
    service_purpose: str = "TLS-encrypted web/API traffic",
    fields: dict | None = None,
    is_remote_access: bool = False,
    now: float | None = None,
    tx_bps: float = 0.0,
    rx_bps: float = 0.0,
    tx_total: int | None = None,
    rx_total: int | None = None,
) -> nm.ConnectionView:
    now = time.time() if now is None else now
    if destination is None:
        destination = nm.DestinationInfo(
            host=remote_host,
            category="public",
            category_label="",
            whois_state="ok",
            owner="Example Corp",
            country_code="US",
            country="United States",
            asn="AS64500",
            plain="Example Corp — United States",
        )
    if fields is None:
        fields = {
            "protocol": proto,
            "src_ip": "10.0.3.1",
            "src_port": local_port,
            "dst_ip": remote_host,
            "dst_host": "",
            "dst_port": remote_port,
            "user_id": 1000,
            "process_id": process_pid,
            "process_path": app_path,
            "process_command": app_path,
        }
    return nm.ConnectionView(
        key=("tcp", state, "10.0.3.1", str(local_port), remote_host, str(remote_port), f"test-{key_suffix}"),
        proto=proto,
        state=state,
        local_host="10.0.3.1",
        local_port=local_port,
        remote_host=remote_host,
        remote_port=remote_port,
        proc_label=f"{app_name.lower()}(4242)",
        category="inbound_listen" if listening else ("inbound" if inbound else "outbound"),
        direction=direction,
        is_inbound=inbound or listening,
        is_listening=listening,
        is_loopback=False,
        app_path=app_path,
        app_name=app_name,
        app_description="Test app",
        app_icon_name="application-x-executable",
        process_pid=process_pid,
        process_user="user",
        process_command=app_path,
        destination=destination,
        service_label=service_label,
        service_purpose=service_purpose,
        first_seen=now - 10,
        last_seen=now,
        tx_bps=tx_bps,
        rx_bps=rx_bps,
        tx_total=tx_total,
        rx_total=rx_total,
        fields=fields,
        is_remote_access=is_remote_access,
    )


class _GuiTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        apply_theme(cls.app)

    def setUp(self):
        # Never scan the developer's real browser favicon databases during
        # offscreen tests.  Widgets call get_library() lazily, which would
        # otherwise start a background scan for real profile directories.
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
        self.socket_uri = f"unix://{self.tempdir.name}/osui.sock"
        self.settings = QSettings(
            os.path.join(self.tempdir.name, "gatekeeper.ini"), QSettings.IniFormat
        )
        self.settings.setValue("onboarding/seen", True)
        self.settings.setValue("ui/close_to_tray_explained", True)
        self.settings.setValue("privacy/mask", False)
        self.bridge = CoreBridge()
        self.server = GatekeeperServer(self.socket_uri, event_sink=self.bridge.emit_event)
        self.controller = GatekeeperController(
            self.server.service,
            self.bridge,
            self.socket_uri,
            settings=self.settings,
            whois_enabled=False,
            sample_interval=0.3,
        )
        self.server.start()
        self.window = MainWindow(self.controller, self.app, self.socket_uri)
        self.controller.start()
        self.window.resize(1200, 720)
        self.window.show()
        _pump(self.app, 150)
        self.daemon = None

    def tearDown(self):
        try:
            if self.daemon is not None:
                self.daemon.close()
        except Exception:
            pass
        try:
            self.window._force_quit = True
            self.window.close()
        except Exception:
            pass
        try:
            self.controller.shutdown()
        except Exception:
            pass
        try:
            self.server.stop()
        except Exception:
            pass
        _pump(self.app, 80)

    def connect_daemon(self):
        self.daemon = MockDaemon(self.socket_uri, log=lambda _m: None)
        self.daemon.start()
        _wait_until(
            self.app,
            lambda: self.controller.connected and self.controller.protected,
            message="daemon did not connect/protect",
        )
        _pump(self.app, 120)
        return self.daemon

    def card_buttons(self, card):
        return {b.text(): b for b in card.findChildren(QtWidgets.QPushButton)}


class PendingFlowTests(_GuiTestBase):
    def test_pending_group_freeze_explicit_decision_and_undo(self):
        daemon = self.connect_daemon()
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Protection on")
        self.assertEqual(self.window.protection_pill.text(), "Protection on")
        self.assertEqual(
            sorted(r.name for r in self.controller.rules),
            ["allow-firefox", "deny-krunner"],
        )

        fut1 = daemon.send_askrule(make_connection("firefox", "example.com"))
        fut2 = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 2)
        _pump(self.app, 250)

        self.assertEqual(len(self.controller.pending_groups()), 1)
        self.assertEqual(
            self.window.windowTitle(), "(!) Gatekeeper — 1 decision waiting"
        )
        self.assertTrue(self.window.activity_page.pending_scroll.isVisible())
        cards = self.window.activity_page._pending_cards
        self.assertEqual(len(cards), 1)
        card = cards[0]
        texts = [lbl.text() for lbl in card.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("Firefox has tried 2 times to connect to" in t for t in texts))
        self.assertIn("1 of 1 waiting", texts)
        self.assertIn("Waiting since", card._time_label.toolTip())
        self.assertFalse(any("remaining" in t.lower() for t in texts))
        # Frozen: no timer, no default decision, no CHANGE_RULE sent.
        _pump(self.app, 500)
        self.assertEqual(self.controller.service.pending_count(), 2)
        self.assertFalse(fut1.done())
        self.assertFalse(fut2.done())
        self.assertEqual(len(daemon.notifications_snapshot()), 0)

        # Explicit Always allow resolves every paused RPC in the group.
        buttons = self.card_buttons(card)
        self.assertIn("Always allow", buttons)
        buttons["Always allow"].click()
        rule1 = fut1.result(timeout=4)
        rule2 = fut2.result(timeout=4)
        self.assertEqual(rule1.action, ACTION_ALLOW)
        self.assertEqual(rule2.action, ACTION_ALLOW)
        # A persistent Always rule is delivered once; the other paused entry
        # gets a distinct one-time rule so the daemon never persists a hidden
        # duplicate.  Both prompts in the group are resolved.
        self.assertEqual(
            {rule1.duration, rule2.duration},
            {DURATION_ALWAYS, DURATION_ONCE},
        )
        self.assertNotEqual(rule1.name, rule2.name)
        persistent = rule1 if rule1.duration == DURATION_ALWAYS else rule2
        one_time = rule2 if persistent is rule1 else rule1
        _wait_until(
            self.app,
            lambda: any(r.name == persistent.name for r in self.controller.rules),
        )
        _wait_until(self.app, lambda: persistent.name in daemon.rules_snapshot())
        self.assertNotIn(one_time.name, daemon.rules_snapshot())
        self.assertEqual(len(daemon.notifications_snapshot()), 0)
        self.assertEqual(self.controller.pending, [])
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Protection on")
        self.assertFalse(self.window.activity_page.pending_scroll.isVisible())
        self.assertEqual(self.window.activity_page._pending_cards, [])
        _wait_until(
            self.app,
            lambda: "Firefox" in self.window.toast.label.text()
            and ("Always allowed" in self.window.toast.label.text()
                 or "Allowed Firefox once" in self.window.toast.label.text()),
            message="pending confirmation toast not shown",
        )
        self.assertTrue(self.window.toast.isVisible())

        # Block while app is open + Undo (deletes after daemon OK).
        fut3 = daemon.send_askrule(make_connection("firefox", "example.org"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, PROMPT_HOLD_MS + 150)
        card = self.window.activity_page._pending_cards[0]
        combos = card.findChildren(QtWidgets.QComboBox)
        self.assertGreaterEqual(len(combos), 2)
        combos[-1].setCurrentIndex(1)  # While app is open
        self.card_buttons(card)["Block"].click()
        rule3 = fut3.result(timeout=4)
        self.assertEqual(rule3.action, "deny")
        self.assertEqual(rule3.duration, DURATION_UNTIL_RESTART)
        _wait_until(
            self.app,
            lambda: any(r.name == rule3.name for r in self.controller.rules),
        )
        _wait_until(self.app, lambda: rule3.name in daemon.rules_snapshot())
        _wait_until(
            self.app,
            lambda: "Blocked Firefox while it is open" in self.window.toast.label.text(),
            message="block confirmation toast not shown",
        )
        self.assertTrue(self.window.toast.undo_button.isVisible())
        self.window.toast.undo_button.click()
        _wait_until(
            self.app,
            lambda: rule3.name not in daemon.rules_snapshot()
            and all(r.name != rule3.name for r in self.controller.rules),
        )
        notifications = daemon.notifications_snapshot()
        self.assertTrue(any(n.type == ui_pb2.DELETE_RULE for n in notifications))
        delete_notif = [n for n in notifications if n.type == ui_pb2.DELETE_RULE][-1]
        self.assertEqual(delete_notif.rules[0].name, rule3.name)
        self.assertEqual(delete_notif.rules[0].action, "")
        self.assertEqual(delete_notif.rules[0].operator.operand, "")

    def test_park_cancel_missed_and_close_to_tray(self):
        daemon = self.connect_daemon()
        fut = daemon.send_askrule(make_connection("curl", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 150)
        card = self.window.activity_page._pending_cards[0]
        buttons = self.card_buttons(card)
        self.assertIn("Skip ›", buttons)
        buttons["Skip ›"].click()
        _pump(self.app, 120)
        self.assertEqual(len(self.controller.pending), 1)
        self.assertEqual(
            self.window.windowTitle(), "(!) Gatekeeper — 1 decision waiting"
        )
        parked = self.window.activity_page._pending_cards[0]
        parked_buttons = self.card_buttons(parked)
        self.assertEqual(list(parked_buttons), ["Show decision"])
        parked_buttons["Show decision"].click()
        _pump(self.app, 120)
        buttons = self.card_buttons(self.window.activity_page._pending_cards[0])
        self.assertIn("Allow once", buttons)
        self.assertIn("Block", buttons)

        # Cancellation (app stopped waiting): missed request, no permission changes.
        rules_before = sorted(r.name for r in self.controller.rules)
        fut.cancel()
        _wait_until(self.app, lambda: len(self.controller.pending) == 0)
        _wait_until(self.app, lambda: len(self.controller.missed) == 1)
        _pump(self.app, 120)
        self.assertTrue(self.window.activity_page.missed_box.isVisible())
        self.assertIn(
            "No longer waiting",
            self.window.activity_page.missed_label.text(),
        )
        self.assertIn(
            "No permission was created or removed",
            self.window.activity_page.missed_label.text(),
        )
        self.assertEqual(sorted(r.name for r in self.controller.rules), rules_before)
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Protection on")
        self.assertEqual(len(daemon.notifications_snapshot()), 0)

        # Closing the window hides to tray instead of quitting.
        self.window.close()
        _pump(self.app, 80)
        self.assertFalse(self.window.isVisible())
        self.assertFalse(self.window._force_quit)
        self.window.open_window(go_activity=True)
        _pump(self.app, 80)
        self.assertTrue(self.window.isVisible())


class DashboardPermissionsTests(_GuiTestBase):
    def _inject_snapshot(self):
        self.window.controller.worker.stop()
        # Drain any snapshot signal already queued from the worker thread
        # before installing the deterministic synthetic snapshot.
        _pump(self.app, 150)
        now = time.time()
        dest = nm.DestinationInfo(
            host="93.184.216.34",
            category="public",
            category_label="",
            whois_state="ok",
            owner="Example Corp",
            country_code="US",
            country="United States",
            asn="AS64500",
            plain="Example Corp — United States",
        )
        local_dest = nm.DestinationInfo(
            host="127.0.0.1",
            category="loopback",
            category_label="loopback (this machine)",
            plain="This computer",
        )
        allowed = _make_view(
            key_suffix="firefox",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            destination=dest,
        )
        blocked = _make_view(
            key_suffix="krunner",
            app_path="/usr/bin/krunner",
            app_name="KRunner",
            remote_host="151.101.1.140",
            remote_port=80,
            local_port=52000,
            fields={
                "protocol": "tcp",
                "src_ip": "10.0.3.1",
                "src_port": 52000,
                "dst_ip": "151.101.1.140",
                "dst_host": "",
                "dst_port": 80,
                "user_id": 1000,
                "process_id": 4343,
                "process_path": "/usr/bin/krunner",
                "process_command": "/usr/bin/krunner",
            },
        )
        listener = _make_view(
            key_suffix="adb",
            app_path="/usr/bin/adb",
            app_name="ADB",
            direction="Info only",
            inbound=True,
            listening=True,
            remote_host="0.0.0.0",
            remote_port=0,
            local_port=5037,
            state="LISTEN",
            destination=local_dest,
            service_label="ADB",
            service_purpose="Android Debug Bridge server",
            fields={
                "protocol": "tcp",
                "src_ip": "127.0.0.1",
                "src_port": 5037,
                "dst_ip": "0.0.0.0",
                "dst_host": "",
                "dst_port": 0,
                "user_id": None,
                "process_id": 4444,
                "process_path": "/usr/bin/adb",
                "process_command": "/usr/bin/adb",
            },
        )
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=1000.0,
            tx_bps=2000.0,
            rx_total=100,
            tx_total=200,
            osn_status="ON (daemon+UI)",
            connections=[allowed, blocked, listener],
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 180)

    def test_activity_filters_inspector_scope_mask_permissions_and_status(self):
        daemon = self.connect_daemon()
        self._inject_snapshot()
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 3)
        texts = {btn.text() for btn in page._filter_buttons.values()}
        self.assertIn("All (3)", texts)
        self.assertIn("Allowed (1)", texts)
        self.assertIn("Blocked (1)", texts)
        self.assertIn("Waiting for you (0)", texts)

        # Filter applies to live rows.
        page._filter_buttons["blocked"].click()
        _pump(self.app, 120)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].view.app_name, "KRunner")
        page._filter_buttons["all"].click()
        _pump(self.app, 120)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 3)

        # Outbound row inspector: scope spelled out, create permission, undo.
        firefox_row = next(r for r in rows if r.view.app_name == "Firefox")
        firefox_row.clicked.emit(firefox_row.view)
        _pump(self.app, 180)
        inspector = page.inspector
        self.assertTrue(inspector.isVisible())
        labels = [lbl.text() for lbl in inspector.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("Example Corp — United States" in t for t in labels))
        self.assertTrue(any("Example Corp" in t for t in labels))
        combos = inspector.findChildren(QtWidgets.QComboBox)
        self.assertEqual(len(combos), 1)
        scope_combo = combos[0]
        self.assertGreaterEqual(scope_combo.count(), 2)
        scope_combo.setCurrentIndex(scope_combo.count() - 1)  # address + port
        _pump(self.app, 60)
        labels = [lbl.text() for lbl in inspector.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("93.184.216.34 port 443 (TCP)" in t for t in labels))

        buttons = {b.text(): b for b in inspector.findChildren(QtWidgets.QPushButton)}
        buttons["Always allow"].click()
        _wait_until(
            self.app,
            lambda: any(
                r.name.startswith("allow-always-list-93-184-216-34-443-tcp")
                for r in self.controller.rules
            ),
        )
        new_rule = next(
            r
            for r in self.controller.rules
            if r.name.startswith("allow-always-list-93-184-216-34-443-tcp")
        )
        self.assertEqual(new_rule.action, ACTION_ALLOW)
        self.assertEqual(new_rule.duration, DURATION_ALWAYS)
        ops = {op.operand: op.data for op in new_rule.operator.list}
        self.assertEqual(ops.get("dest.ip"), "93.184.216.34")
        self.assertEqual(ops.get("dest.port"), "443")
        self.assertEqual(ops.get("protocol"), "tcp")
        _wait_until(self.app, lambda: new_rule.name in daemon.rules_snapshot())
        notifs = [
            n
            for n in daemon.notifications_snapshot()
            if n.type == ui_pb2.CHANGE_RULE
        ]
        self.assertTrue(any(n.rules[0].name == new_rule.name for n in notifs))
        _wait_until(
            self.app,
            lambda: "Always allowed Firefox" in self.window.toast.label.text(),
            message="inspector confirmation toast not shown",
        )
        self.assertTrue(self.window.toast.undo_button.isVisible())

        # Inbound/listener rows are read-only in the inspector.
        adb_row = next(r for r in rows if r.view.app_name == "ADB")
        adb_row.clicked.emit(adb_row.view)
        _pump(self.app, 160)
        labels = [lbl.text() for lbl in inspector.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("information only" in t for t in labels))
        button_texts = [b.text() for b in inspector.findChildren(QtWidgets.QPushButton)]
        self.assertNotIn("Always allow", button_texts)
        self.assertNotIn("Block", button_texts)

        # Permissions page shows human sentences; privacy mask hides destinations.
        self.window._select_page(2)
        _pump(self.app, 160)
        perm_page = self.window.permissions_page
        rows_perm = perm_page.findChildren(QtWidgets.QFrame, "PermissionRow")
        self.assertGreaterEqual(len(rows_perm), 3)
        new_row = next(r for r in rows_perm if r.rule.name == new_rule.name)
        all_texts = [l.text() for l in new_row.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("93.184.216.34" in t for t in all_texts))

        self.window.mask_btn.click()
        _pump(self.app, 160)
        self.assertTrue(self.controller.mask)
        self.assertEqual(self.window.mask_btn.text(), "Privacy mask: On")
        rows_perm = perm_page.findChildren(QtWidgets.QFrame, "PermissionRow")
        new_row = next(r for r in rows_perm if r.rule.name == new_rule.name)
        masked_texts = [l.text() for l in new_row.findChildren(QtWidgets.QLabel)]
        self.assertFalse(any("93.184.216.34" in t for t in masked_texts))
        self.assertTrue(any("hidden destination" in t.lower() for t in masked_texts))

        self.window.mask_btn.click()
        _pump(self.app, 160)
        self.assertFalse(self.controller.mask)

        # Toggle sends ENABLE/DISABLE_RULE with the full rule.
        rows_perm = perm_page.findChildren(QtWidgets.QFrame, "PermissionRow")
        new_row = next(r for r in rows_perm if r.rule.name == new_rule.name)
        new_row.toggle_box.click()
        _wait_until(
            self.app,
            lambda: next(
                (r for r in self.controller.rules if r.name == new_rule.name), None
            )
            is not None
            and next(r for r in self.controller.rules if r.name == new_rule.name).enabled
            is False,
        )
        disable_notif = [
            n for n in daemon.notifications_snapshot() if n.type == ui_pb2.DISABLE_RULE
        ][-1]
        self.assertEqual(disable_notif.rules[0].name, new_rule.name)
        self.assertFalse(disable_notif.rules[0].enabled)
        self.assertEqual(len(disable_notif.rules[0].operator.list), 4)
        rows_perm = perm_page.findChildren(QtWidgets.QFrame, "PermissionRow")
        new_row = next(r for r in rows_perm if r.rule.name == new_rule.name)
        new_row.toggle_box.click()
        _wait_until(
            self.app,
            lambda: next(r for r in self.controller.rules if r.name == new_rule.name).enabled
            is True,
        )
        enable_notif = [
            n for n in daemon.notifications_snapshot() if n.type == ui_pb2.ENABLE_RULE
        ][-1]
        self.assertTrue(enable_notif.rules[0].enabled)
        self.assertEqual(len(enable_notif.rules[0].operator.list), 4)

        # Delete sends stub -> undo restores full rule within 10s.
        rows_perm = perm_page.findChildren(QtWidgets.QFrame, "PermissionRow")
        new_row = next(r for r in rows_perm if r.rule.name == new_rule.name)
        remove_btn = next(
            b for b in new_row.findChildren(QtWidgets.QPushButton) if b.text() == "Remove"
        )
        remove_btn.click()
        _wait_until(
            self.app, lambda: new_rule.name not in daemon.rules_snapshot()
        )
        _wait_until(
            self.app,
            lambda: "Permission removed" in self.window.toast.label.text(),
            message="delete toast not shown",
        )
        self.window.toast.undo_button.click()
        _wait_until(
            self.app,
            lambda: new_rule.name in daemon.rules_snapshot()
            and any(r.name == new_rule.name for r in self.controller.rules),
            message="undo did not restore permission in service/daemon",
        )
        restored = [
            n for n in daemon.notifications_snapshot() if n.type == ui_pb2.CHANGE_RULE
        ][-1]
        self.assertEqual(restored.rules[0].name, new_rule.name)
        self.assertEqual(len(restored.rules[0].operator.list), 4)

        # Apps page master toggle + undo.
        self.window._select_page(1)
        _pump(self.app, 180)
        app_page = self.window.apps_page
        cards = app_page.findChildren(QtWidgets.QFrame, "AppCard")
        firefox_card = next(
            c for c in cards if c.app_data["name"] == "Firefox"
        )
        fx_buttons = {b.text(): b for b in firefox_card.findChildren(QtWidgets.QPushButton)}
        self.assertEqual(firefox_card.app_data["state"], "allowed")
        fx_buttons["Blocked"].click()
        _wait_until(
            self.app,
            lambda: next(r for r in self.controller.rules if r.name == "allow-firefox").action
            == "deny",
        )
        _wait_until(
            self.app,
            lambda: "Blocked Firefox from using the internet" in self.window.toast.label.text(),
        )
        self.window.toast.undo_button.click()
        _wait_until(
            self.app,
            lambda: next(r for r in self.controller.rules if r.name == "allow-firefox").action
            == "allow",
        )
        _pump(self.app, 150)
        cards = app_page.findChildren(QtWidgets.QFrame, "AppCard")
        firefox_card = next(c for c in cards if c.app_data["name"] == "Firefox")
        fx_buttons = {b.text(): b for b in firefox_card.findChildren(QtWidgets.QPushButton)}
        fx_buttons["Ask me"].click()
        _wait_until(
            self.app,
            lambda: all(r.name != "allow-firefox" for r in self.controller.rules),
        )
        _wait_until(
            self.app,
            lambda: "Firefox will ask when it connects" in self.window.toast.label.text(),
        )
        self.window.toast.undo_button.click()
        _wait_until(
            self.app,
            lambda: any(r.name == "allow-firefox" for r in self.controller.rules),
        )

        # Protection pause/restore updates honest status everywhere.
        results = []

        def cb(res):
            results.append(res)

        self.controller.set_interception_async(False, cb)
        _wait_until(self.app, lambda: results and results[0].ok)
        _pump(self.app, 160)
        self.assertFalse(self.controller.protected)
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Bypassed — not checking")
        self.window._select_page(0)
        _pump(self.app, 100)
        self.assertTrue(page.protection_banner.isVisible())
        self.window._select_page(3)
        _pump(self.app, 120)
        self.assertEqual(self.window.settings_page.status_pill.text(), "Bypassed — not checking")

        results.clear()
        self.controller.set_interception_async(True, cb)
        _wait_until(self.app, lambda: results and results[0].ok)
        _pump(self.app, 160)
        self.assertTrue(self.controller.protected)
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Protection on")
        self.assertEqual(self.window.settings_page.status_pill.text(), "Protection is on")

        # Advanced mode and welcome dialog construct and render.
        adv = AdvancedDialog(self.controller, self.window)
        self.assertEqual(adv._rules_table.rowCount(), len(self.controller.rules))
        self.assertEqual(adv._conns_table.rowCount(), 3)
        adv.close()
        welcome = WelcomeDialog(self.window)
        labels = [l.text() for l in welcome.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("Apps ask, you decide." in t for t in labels))
        self.assertTrue(any("Gatekeeper never chooses for" in t for t in labels))
        welcome.close()


class SpeedAndScrollTests(_GuiTestBase):
    def _synthetic_snapshot(self, connections):
        now = time.time()
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=connections,
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 160)

    def test_live_connection_speeds_shown_in_row_and_inspector(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        dest = nm.DestinationInfo(
            host="93.184.216.34",
            category="public",
            category_label="",
            whois_state="ok",
            owner="Example Corp",
            country_code="US",
            country="United States",
            asn="AS64500",
            plain="Example Corp — United States",
        )
        view = _make_view(
            key_suffix="speed",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            destination=dest,
            tx_bps=1_000_000.0,
            rx_bps=500_000.0,
            tx_total=12_345,
            rx_total=67_890,
        )
        self._synthetic_snapshot([view])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        speed_labels = [
            lbl.text() for lbl in rows[0].findChildren(QtWidgets.QLabel, "RowSpeed")
        ]
        self.assertEqual(speed_labels, ["↑ 1.00 Mb/s", "↓ 500.00 kb/s"])

        rows[0].clicked.emit(rows[0].view)
        _pump(self.app, 160)
        labels = [lbl.text() for lbl in page.inspector.findChildren(QtWidgets.QLabel)]
        self.assertIn("↑ 1.00 Mb/s  ↓ 500.00 kb/s", labels)
        self.assertTrue(any("Sent 12.06 KiB" in t and "Received 66.30 KiB" in t for t in labels))

        # A later snapshot refreshes the already-open inspector's live
        # speed/transferred numbers without needing another click.
        updated = _make_view(
            key_suffix="speed",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            destination=dest,
            tx_bps=2_000_000.0,
            rx_bps=250_000.0,
            tx_total=14_345,
            rx_total=68_000,
        )
        self._synthetic_snapshot([updated])
        labels = [lbl.text() for lbl in page.inspector.findChildren(QtWidgets.QLabel)]
        self.assertIn("↑ 2.00 Mb/s  ↓ 250.00 kb/s", labels)
        self.assertTrue(any("Sent 14.01 KiB" in t for t in labels))

    def test_hidden_system_process_is_information_only(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        dest = nm.DestinationInfo(
            host="104.21.39.242",
            category="public",
            category_label="",
            whois_state="ok",
            owner="Cloudflare, Inc.",
            country_code="US",
            country="United States",
            asn="AS13335",
            plain="Cloudflare, Inc. — United States",
        )
        view = _make_view(
            key_suffix="hidden",
            app_path="",
            app_name="System process (hidden)",
            remote_host="104.21.39.242",
            destination=dest,
            tx_bps=0.0,
            rx_bps=0.0,
            tx_total=1736,
            rx_total=4530,
            fields={
                "protocol": "tcp",
                "src_ip": "10.0.3.1",
                "src_port": 40000,
                "dst_ip": "104.21.39.242",
                "dst_host": "",
                "dst_port": 443,
                "user_id": 0,
                "process_id": None,
                "process_path": "",
                "process_command": "",
            },
        )
        self._synthetic_snapshot([view])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.controller.permission_status(rows[0].view), ("Info only", "neutral"))
        # Still shows live speed (even if idle).
        speed_labels = [l.text() for l in rows[0].findChildren(QtWidgets.QLabel, "RowSpeed")]
        self.assertEqual(speed_labels, ["↑ 0 b/s", "↓ 0 b/s"])
        rows[0].clicked.emit(rows[0].view)
        _pump(self.app, 180)
        labels = [l.text() for l in page.inspector.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("shown for information only" in t for t in labels))
        buttons = [b.text() for b in page.inspector.findChildren(QtWidgets.QPushButton)]
        self.assertNotIn("Always allow", buttons)
        self.assertNotIn("Allow once", buttons)
        self.assertNotIn("Block", buttons)
        # Even if a decision signal arrives directly, no failing permission
        # attempt or error toast is produced.
        page.inspector.decision_requested.emit(rows[0].view, "allow", "always", "app")
        _pump(self.app, 100)
        self.assertNotIn("Couldn't create permission", self.window.toast.label.text())

    def test_hidden_system_processes_keep_unique_cards_and_no_master_controls(self):
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        first = _make_view(
            key_suffix="hidden-a",
            app_path="",
            app_name="System process (hidden)",
            remote_host="104.21.39.242",
            process_pid=111,
            fields={
                "protocol": "tcp",
                "src_ip": "10.0.3.1",
                "src_port": 40000,
                "dst_ip": "104.21.39.242",
                "dst_host": "",
                "dst_port": 443,
                "user_id": 0,
                "process_id": 111,
                "process_path": "",
                "process_command": "",
            },
        )
        second = _make_view(
            key_suffix="hidden-b",
            app_path="",
            app_name="System process (hidden)",
            remote_host="104.21.39.242",
            process_pid=222,
            fields={
                "protocol": "tcp",
                "src_ip": "10.0.3.1",
                "src_port": 40001,
                "dst_ip": "104.21.39.242",
                "dst_host": "",
                "dst_port": 443,
                "user_id": 0,
                "process_id": 222,
                "process_path": "",
                "process_command": "",
            },
        )
        self._synthetic_snapshot([first, second])
        self.window._select_page(1)
        _pump(self.app, 180)
        app_page = self.window.apps_page
        cards = app_page.findChildren(QtWidgets.QFrame, "AppCard")
        self.assertEqual(len(cards), 2)
        keys = {c.app_data["key"] for c in cards}
        self.assertEqual(keys, {"hidden-pid-111", "hidden-pid-222"})
        for card in cards:
            self.assertEqual(card.findChildren(QtWidgets.QPushButton), [])
            labels = [lbl.text() for lbl in card.findChildren(QtWidgets.QLabel)]
            self.assertIn("Info only", labels)
        card = next(c for c in cards if c.app_data["key"] == "hidden-pid-222")
        card.clicked.emit(card.app_data)
        _pump(self.app, 120)
        self.assertEqual(app_page._selected_identifier, "hidden-pid-222")
        drawer_labels = [
            lbl.text() for lbl in app_page.drawer.findChildren(QtWidgets.QLabel)
        ]
        self.assertTrue(any("Info only" in t for t in drawer_labels))

    def test_inspector_decision_resolves_waiting_askrule_instead_of_adding_rule(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        fut = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 120)
        view = _make_view(
            key_suffix="pending-inspector",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            process_pid=4242,
        )
        self._synthetic_snapshot([view])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.controller.permission_status(rows[0].view), ("Waiting for you", "waiting"))
        rows[0].clicked.emit(rows[0].view)
        _pump(self.app, 160)
        buttons = {
            b.text(): b for b in page.inspector.findChildren(QtWidgets.QPushButton)
        }
        self.assertIn("Allow once", buttons)
        buttons["Allow once"].click()
        result = fut.result(timeout=5.0)
        self.assertEqual(result.duration, "once")
        _wait_until(self.app, lambda: len(self.controller.pending) == 0)
        _wait_until(
            self.app,
            lambda: "Allowed Firefox once" in self.window.toast.label.text(),
            message="pending confirmation toast not shown",
        )
        self.assertEqual(daemon.received_notifications, [])
        self.assertNotIn(
            "Couldn't create permission", self.window.toast.label.text()
        )
        self.assertEqual(
            sorted(r.name for r in self.controller.rules),
            ["allow-firefox", "deny-krunner"],
        )

    def test_dialog_exec_does_not_leak_child_dialogs(self):
        before = len(self.window.findChildren(QtWidgets.QDialog))
        dialog = QtWidgets.QDialog(self.window)
        QtCore.QTimer.singleShot(0, dialog.accept)
        self.window._exec_dialog(dialog)
        self.app.sendPostedEvents(None, QtCore.QEvent.DeferredDelete)
        _pump(self.app, 80)
        after = len(self.window.findChildren(QtWidgets.QDialog))
        self.assertEqual(after, before)

    def test_scroll_position_preserved_on_app_block_and_permission_toggle(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        now = time.time()
        conns = []
        for idx in range(16):
            app_path = f"/usr/bin/demoapp{idx}"
            conns.append(
                _make_view(
                    key_suffix=f"demo{idx}",
                    app_path=app_path,
                    app_name=f"Demo App {idx}",
                    remote_host=f"10.0.0.{idx + 2}",
                    remote_port=443,
                    local_port=40000 + idx,
                    destination=nm.DestinationInfo(
                        host=f"10.0.0.{idx + 2}",
                        category="private",
                        category_label="private LAN",
                        plain="Local network / tether",
                    ),
                    fields={
                        "protocol": "tcp",
                        "src_ip": "10.0.3.1",
                        "src_port": 40000 + idx,
                        "dst_ip": f"10.0.0.{idx + 2}",
                        "dst_host": "",
                        "dst_port": 443,
                        "user_id": 1000,
                        "process_id": 5000 + idx,
                        "process_path": app_path,
                        "process_command": app_path,
                    },
                    now=now,
                )
            )
        self._synthetic_snapshot(conns)

        # Apps page: block one app and make sure the list stays where it was.
        self.window._select_page(1)
        _pump(self.app, 180)
        app_page = self.window.apps_page
        app_scroll = app_page.scroll.verticalScrollBar()
        self.assertGreater(app_scroll.maximum(), 100)
        target_pos = min(260, app_scroll.maximum())
        app_scroll.setValue(target_pos)
        _pump(self.app, 80)
        self.assertEqual(app_scroll.value(), target_pos)
        cards = app_page.findChildren(QtWidgets.QFrame, "AppCard")
        card = next(
            c for c in cards if c.app_data.get("identifier") == "/usr/bin/demoapp8"
        )
        block_btn = next(
            b for b in card.findChildren(QtWidgets.QPushButton) if b.text() == "Blocked"
        )
        block_btn.click()
        _wait_until(
            self.app,
            lambda: any(
                r.name.startswith("deny-always-simple-usr-bin-demoapp8")
                for r in self.controller.rules
            ),
        )
        _pump(self.app, 260)
        self.assertEqual(app_scroll.value(), target_pos)
        self.assertGreater(app_scroll.value(), 0)

        # Permissions page: add enough permissions to scroll, then toggle one
        # off and verify the viewport doesn't jump to the top.
        from gatekeeper.rules import build_rule
        from types import SimpleNamespace

        for idx in range(16):
            app_path = f"/usr/bin/demoapp{idx}"
            pseudo = SimpleNamespace(
                process_path=app_path,
                process_args=[],
                process_id=0,
                dst_host="",
                dst_ip="",
                dst_port=0,
                protocol="",
            )
            existing = [r.name for r in self.controller.rules]
            rule = build_rule(
                pseudo, "allow", DURATION_ALWAYS, scope="app", existing_names=existing
            )
            res = self.controller.service.add_rule(rule)
            self.assertTrue(res.ok, res.error)
        _pump(self.app, 260)
        self.window._select_page(2)
        _pump(self.app, 180)
        perm_page = self.window.permissions_page
        perm_scroll = perm_page.scroll.verticalScrollBar()
        self.assertGreater(perm_scroll.maximum(), 100)
        target_pos = min(300, perm_scroll.maximum())
        perm_scroll.setValue(target_pos)
        _pump(self.app, 80)
        self.assertEqual(perm_scroll.value(), target_pos)
        rows = perm_page.findChildren(QtWidgets.QFrame, "PermissionRow")
        # Pick a row that exists after scrolling to the current viewport.
        row = next(
            r for r in rows if r.rule.name.startswith("allow-always-simple-usr-bin-demoapp")
        )
        target_rule_name = row.rule.name
        row.toggle_box.click()
        _wait_until(
            self.app,
            lambda: any(
                r.name == target_rule_name and not r.enabled
                for r in self.controller.rules
            ),
        )
        _pump(self.app, 260)
        self.assertEqual(perm_scroll.value(), target_pos)
        self.assertGreater(perm_scroll.value(), 0)




class NewUiRequestTests(_GuiTestBase):
    def _inject(self, conns):
        now = time.time()
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=conns,
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 180)

    def test_activity_apps_are_a_collapsible_tree(self):
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        ff1 = _make_view(
            key_suffix="tree-ff1",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=51001,
        )
        ff2 = _make_view(
            key_suffix="tree-ff2",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.35",
            local_port=51002,
        )
        kr = _make_view(
            key_suffix="tree-kr",
            app_path="/usr/bin/krunner",
            app_name="KRunner",
            remote_host="93.184.216.36",
            local_port=51003,
        )
        self._inject([ff1, ff2, kr])
        page = self.window.activity_page
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        self.assertEqual(len(headers), 2)
        self.assertEqual(sorted(h.group_key for h in headers), [
            "app:/usr/bin/krunner",
            "app:/usr/lib/firefox/firefox",
        ])
        # Connections are still present, but grouped and collapsed by default.
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 3)
        self.assertFalse(any(r.isVisible() for r in rows))
        ff_header = next(h for h in headers if "firefox" in h.group_key)
        ff_header.toggled.emit(ff_header.group_key)
        _pump(self.app, 100)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        visible = [r for r in rows if r.isVisible()]
        self.assertEqual(len(visible), 2)
        self.assertTrue(all("Firefox" in r.view.app_name for r in visible))
        # Expand all / collapse all controls.
        page.expand_all_btn.click()
        _pump(self.app, 80)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertTrue(all(r.isVisible() for r in rows))
        page.collapse_all_btn.click()
        _pump(self.app, 80)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertFalse(any(r.isVisible() for r in rows))

    def test_apps_page_exposes_inline_tree_children(self):
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        ff = _make_view(
            key_suffix="apps-tree-ff",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=51100,
        )
        self._inject([ff])
        self.window._select_page(1)
        _pump(self.app, 120)
        page = self.window.apps_page
        cards = page.findChildren(QtWidgets.QFrame, "AppCard")
        card = next(c for c in cards if c.app_data["name"] == "Firefox")
        self.assertIsInstance(card.expand_button, QtWidgets.QToolButton)
        self.assertFalse(card.expanded)
        children = page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
        self.assertTrue(children)
        self.assertTrue(all(not c.isVisible() for c in children))
        card.expand_button.click()
        _pump(self.app, 120)
        cards = page.findChildren(QtWidgets.QFrame, "AppCard")
        card = next(c for c in cards if c.app_data["name"] == "Firefox")
        self.assertTrue(card.expanded)
        children = page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
        self.assertTrue(any(c.isVisible() for c in children))
        labels = [
            lbl.text()
            for c in children
            for lbl in c.findChildren(QtWidgets.QLabel)
        ]
        self.assertTrue(any("Example Corp" in t for t in labels))

    def test_clicking_alert_opens_allow_block_dialog_and_clears_alert(self):
        daemon = self.connect_daemon()
        fut = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 140)
        page = self.window.activity_page
        card = page._pending_cards[0]
        card.activated.emit()
        _pump(self.app, 100)
        dialog = page._decision_dialog
        self.assertIsNotNone(dialog)
        self.assertTrue(dialog.isVisible())
        buttons = {b.text(): b for b in dialog.findChildren(QtWidgets.QPushButton)}
        self.assertIn("Allow once", buttons)
        self.assertIn("Always allow", buttons)
        self.assertIn("Block", buttons)
        self.assertIn("Keep waiting", buttons)
        buttons["Always allow"].click()
        # Alert disappears immediately, without waiting for the daemon RPC.
        self.assertEqual(self.controller.pending, [])
        self.assertEqual(page._pending_cards, [])
        self.assertFalse(page.pending_scroll.isVisible())
        rule = fut.result(timeout=4)
        self.assertEqual(rule.action, ACTION_ALLOW)
        self.assertEqual(rule.duration, DURATION_ALWAYS)
        _wait_until(
            self.app,
            lambda: any(r.name == rule.name for r in self.controller.rules),
        )

    def test_notification_click_opens_decision_dialog(self):
        daemon = self.connect_daemon()
        fut = daemon.send_askrule(make_connection("firefox", "example.org"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 120)
        page = self.window.activity_page
        key = self.controller.pending_groups()[0].group_key
        self.window._on_notification_activated(key)
        _pump(self.app, 80)
        dialog = page._decision_dialog
        self.assertIsNotNone(dialog)
        buttons = {b.text(): b for b in dialog.findChildren(QtWidgets.QPushButton)}
        buttons["Block"].click()
        self.assertEqual(page._pending_cards, [])
        rule = fut.result(timeout=4)
        self.assertEqual(rule.action, "deny")
        self.assertEqual(rule.duration, DURATION_ALWAYS)

    def test_block_major_server_checkboxes_create_visible_rules(self):
        daemon = self.connect_daemon()
        self.window._select_page(3)
        _pump(self.app, 120)
        settings = self.window.settings_page
        self.assertIn("google", settings.service_checks)
        self.assertFalse(settings.service_checks["google"].isChecked())
        settings.service_checks["google"].click()
        _wait_until(
            self.app,
            lambda: any(r.name == "block-major-google" for r in self.controller.rules),
        )
        rule = next(r for r in self.controller.rules if r.name == "block-major-google")
        self.assertEqual(rule.action, "deny")
        self.assertEqual(rule.duration, DURATION_ALWAYS)
        self.assertTrue(rule.enabled)
        self.assertEqual(rule.operator.operand, "dest.host")
        self.assertEqual(rule.operator.type, "regexp")
        self.assertIn(r"google\.com", rule.operator.data)
        self.assertIn(r"youtube\.com", rule.operator.data)
        _wait_until(self.app, lambda: "block-major-google" in daemon.rules_snapshot())
        _wait_until(self.app, lambda: settings.service_checks["google"].isChecked())
        # It is a normal visible permission, phrased for all apps.
        self.window._select_page(2)
        _pump(self.app, 120)
        labels = [
            lbl.text()
            for lbl in self.window.permissions_page.findChildren(QtWidgets.QLabel)
        ]
        self.assertTrue(
            any("All apps are blocked from Google & YouTube" in t for t in labels)
        )
        # Unchecking removes it again.
        self.window._select_page(3)
        _pump(self.app, 100)
        settings = self.window.settings_page
        settings.service_checks["google"].click()
        _wait_until(
            self.app,
            lambda: all(r.name != "block-major-google" for r in self.controller.rules),
        )
        _wait_until(self.app, lambda: "block-major-google" not in daemon.rules_snapshot())
        self.assertFalse(settings.service_checks["google"].isChecked())

    def test_block_linux_port_checkboxes_create_visible_rules(self):
        daemon = self.connect_daemon()
        self.window._select_page(3)
        _pump(self.app, 120)
        settings = self.window.settings_page
        for key in ("cups", "avahi", "netbios", "ssh"):
            self.assertIn(key, settings.service_checks)
        self.assertFalse(settings.service_checks["avahi"].isChecked())
        self.assertIn("outgoing traffic", settings.service_checks["avahi"].toolTip())
        settings.service_checks["avahi"].click()
        _wait_until(
            self.app,
            lambda: any(
                r.name == "block-linux-avahi" for r in self.controller.rules
            ),
        )
        rule = next(
            r for r in self.controller.rules if r.name == "block-linux-avahi"
        )
        self.assertEqual(rule.action, "deny")
        self.assertEqual(rule.duration, DURATION_ALWAYS)
        self.assertTrue(rule.enabled)
        self.assertEqual(rule.operator.operand, "dest.port")
        self.assertEqual(rule.operator.type, "regexp")
        self.assertEqual(rule.operator.data, "^(5353)$")
        _wait_until(
            self.app,
            lambda: "block-linux-avahi" in daemon.rules_snapshot(),
        )
        _wait_until(
            self.app,
            lambda: settings.service_checks["avahi"].isChecked(),
        )
        self.window._select_page(2)
        _pump(self.app, 120)
        labels = [
            lbl.text()
            for lbl in self.window.permissions_page.findChildren(QtWidgets.QLabel)
        ]
        self.assertTrue(
            any("All apps are blocked from Avahi / mDNS" in t for t in labels)
        )
        self.window._select_page(3)
        _pump(self.app, 100)
        settings = self.window.settings_page
        settings.service_checks["avahi"].click()
        _wait_until(
            self.app,
            lambda: all(
                r.name != "block-linux-avahi" for r in self.controller.rules
            ),
        )
        _wait_until(
            self.app,
            lambda: "block-linux-avahi" not in daemon.rules_snapshot(),
        )
        self.assertFalse(settings.service_checks["avahi"].isChecked())

    def test_bypass_button_releases_pending_and_restores_protection(self):
        daemon = self.connect_daemon()
        fut = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 120)
        before_rules = sorted(r.name for r in self.controller.rules)
        self.assertTrue(self.window.bypass_action.isEnabled())
        self.assertEqual(
            self.window.bypass_action.text(), "Bypass until I turn it back on"
        )
        self.window.bypass_action.trigger()
        _wait_until(
            self.app,
            lambda: len(self.controller.pending) == 0,
            message="bypass did not release the waiting request",
        )
        rule = fut.result(timeout=4)
        self.assertEqual(rule.action, "allow")
        self.assertEqual(rule.duration, "once")
        _wait_until(self.app, lambda: not self.controller.protected)
        self.assertTrue(
            "Gatekeeper bypassed" in self.window.toast.label.text()
            or "Allowed Firefox once" in self.window.toast.label.text()
        )
        self.assertEqual(self.controller.pending, [])
        self.assertEqual(sorted(r.name for r in self.controller.rules), before_rules)
        self.assertEqual(self.window.bypass_action.text(), "Restore protection")
        self.assertEqual(
            self.window.protection_pill.text(), "Bypassed — not checking"
        )
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Bypassed — not checking")
        # The Settings button is the same one-click bypass toggle.
        self.window._select_page(3)
        _pump(self.app, 120)
        settings = self.window.settings_page
        self.assertEqual(settings.toggle_btn.text(), "Restore protection")
        settings.toggle_btn.click()
        _wait_until(self.app, lambda: self.controller.protected)
        _pump(self.app, 120)
        self.assertEqual(
            self.window.bypass_action.text(), "Bypass until I turn it back on"
        )
        self.assertEqual(self.window.protection_pill.text(), "Protection on")
        self.assertEqual(
            settings.toggle_btn.text(), "Bypass Gatekeeper (allow everything)"
        )
        self.assertEqual(self.window.windowTitle(), "Gatekeeper — Protection on")


class AppTreeConnectionControlsTests(_GuiTestBase):
    def test_app_tree_connection_block_unblock_and_permission_toggle(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        view = _make_view(
            key_suffix="tree-block",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            remote_port=443,
            proto="tcp",
            process_pid=4242,
        )
        now = time.time()
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=[view],
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 160)
        self.window._select_page(1)
        _pump(self.app, 120)
        page = self.window.apps_page
        card = next(
            c
            for c in page.findChildren(QtWidgets.QFrame, "AppCard")
            if c.app_data["name"] == "Firefox"
        )
        card.expand_button.click()
        _pump(self.app, 140)
        children = page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
        checks = [
            cb for c in children for cb in c.findChildren(QtWidgets.QCheckBox)
        ]
        block_check = next(cb for cb in checks if cb.text() == "Block")
        self.assertFalse(block_check.isChecked())
        block_check.click()
        _wait_until(
            self.app,
            lambda: any(
                r.name.startswith("deny-always-list-93-184-216-34-443-tcp")
                for r in self.controller.rules
            ),
        )
        new_rule = next(
            r
            for r in self.controller.rules
            if r.name.startswith("deny-always-list-93-184-216-34-443-tcp")
        )
        self.assertEqual(new_rule.action, "deny")
        self.assertEqual(new_rule.duration, DURATION_ALWAYS)
        _wait_until(self.app, lambda: new_rule.name in daemon.rules_snapshot())
        _pump(self.app, 140)
        children = page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
        checks = [
            cb for c in children for cb in c.findChildren(QtWidgets.QCheckBox)
        ]
        block_check = next(cb for cb in checks if cb.text() == "Block")
        self.assertTrue(block_check.isChecked())
        # Unticking removes the connection block again.
        block_check.click()
        _wait_until(
            self.app,
            lambda: all(r.name != new_rule.name for r in self.controller.rules),
        )
        _wait_until(self.app, lambda: new_rule.name not in daemon.rules_snapshot())
        _pump(self.app, 140)
        children = page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
        checks = [
            cb for c in children for cb in c.findChildren(QtWidgets.QCheckBox)
        ]
        block_check = next(cb for cb in checks if cb.text() == "Block")
        self.assertFalse(block_check.isChecked())
        # Permission rows inside the tree also have an on/off checkbox.
        on_check = next((cb for cb in checks if cb.text() == "On"), None)
        self.assertIsNotNone(on_check)
        on_check.click()
        _wait_until(
            self.app,
            lambda: next(r for r in self.controller.rules if r.name == "allow-firefox").enabled
            is False,
        )
        _pump(self.app, 140)
        children = page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
        checks = [
            cb for c in children for cb in c.findChildren(QtWidgets.QCheckBox)
        ]
        on_check = next(cb for cb in checks if cb.text() == "On")
        self.assertFalse(on_check.isChecked())
        on_check.click()
        _wait_until(
            self.app,
            lambda: next(r for r in self.controller.rules if r.name == "allow-firefox").enabled
            is True,
        )


class NoFlickerTests(_GuiTestBase):
    def test_snapshot_updates_reuse_allowed_rows_and_inspector_widgets(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 120)
        now = time.time()
        view1 = _make_view(
            key_suffix="flicker",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            remote_port=443,
            local_port=52001,
            tx_bps=0.0,
            rx_bps=0.0,
            tx_total=100,
            rx_total=200,
            now=now,
        )
        snap1 = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=[view1],
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap1)
        _pump(self.app, 160)
        page = self.window.activity_page
        page._filter_buttons["allowed"].click()
        _pump(self.app, 120)
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(headers), 1)
        self.assertEqual(len(rows), 1)
        rows[0].clicked.emit(rows[0].view)
        _pump(self.app, 120)
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        header_before = headers[0]
        row_before = rows[0]
        inspector_speed_before = page.inspector._detail_values["Live speed"]
        self.assertEqual(inspector_speed_before.text(), "↑ 0 b/s  ↓ 0 b/s")

        view2 = _make_view(
            key_suffix="flicker",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            remote_port=443,
            local_port=52001,
            tx_bps=1_000_000.0,
            rx_bps=500_000.0,
            tx_total=1200,
            rx_total=3400,
            now=now + 1,
        )
        snap2 = nm.Snapshot(
            timestamp=now + 1,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=[view2],
            last_activity=now + 1,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap2)
        _pump(self.app, 160)
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(headers), 1)
        self.assertEqual(len(rows), 1)
        self.assertIs(headers[0], header_before)
        self.assertIs(rows[0], row_before)
        speed_labels = [
            lbl.text() for lbl in rows[0].findChildren(QtWidgets.QLabel, "RowSpeed")
        ]
        self.assertEqual(speed_labels, ["↑ 1.00 Mb/s", "↓ 500.00 kb/s"])
        header_speeds = [
            lbl.text() for lbl in headers[0].findChildren(QtWidgets.QLabel, "RowSpeed")
        ]
        self.assertEqual(header_speeds, ["↑ 1.00 Mb/s", "↓ 500.00 kb/s"])
        # Open inspector updates its live labels in place too.
        self.assertIs(
            page.inspector._detail_values["Live speed"], inspector_speed_before
        )
        self.assertEqual(inspector_speed_before.text(), "↑ 1.00 Mb/s  ↓ 500.00 kb/s")

    def test_pending_retry_card_updates_in_place(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        fut1 = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 150)
        page = self.window.activity_page
        card = page._pending_cards[0]
        self.assertIn("wants to connect", card._title_label.text())

        fut2 = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 2)
        _pump(self.app, 150)
        self.assertEqual(len(page._pending_cards), 1)
        self.assertIs(page._pending_cards[0], card)
        self.assertEqual(card.group.count, 2)
        self.assertIn("has tried 2 times", card._title_label.text())
        self.assertEqual(card._position_label.text(), "1 of 1 waiting")

        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        _wait_until(self.app, lambda: fut1.done() and fut2.done())
        fut1.result(timeout=1)
        fut2.result(timeout=1)

    def test_apps_page_reuses_cards_and_expanded_children_without_full_render(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        now = time.time()
        view1 = _make_view(
            key_suffix="apps-flicker-a",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            remote_host="93.184.216.34",
            remote_port=443,
            local_port=53001,
            now=now,
        )
        snap1 = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=[view1],
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap1)
        _pump(self.app, 160)
        apps_page = self.window.apps_page
        key = next(
            k
            for k, d in apps_page._apps_by_id.items()
            if d.get("identifier") == "/opt/firefox/firefox-bin"
        )
        apps_page._on_app_expanded(key)
        _pump(self.app, 120)
        card = apps_page._cards[key]
        children = apps_page._children_by_key.get(key)
        self.assertIsNotNone(children)
        self.assertIn(key, apps_page._expanded_apps)

        github_dest = nm.DestinationInfo(
            host="github.com",
            category="public",
            category_label="",
            whois_state="ok",
            owner="GitHub, Inc.",
            country_code="US",
            country="United States",
            asn="AS36459",
            plain="GitHub, Inc. — United States",
        )
        view2 = _make_view(
            key_suffix="apps-flicker-b",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            remote_host="140.82.112.3",
            remote_port=443,
            local_port=53002,
            destination=github_dest,
            tx_bps=1000.0,
            rx_bps=2000.0,
            now=now + 1,
        )
        snap2 = nm.Snapshot(
            timestamp=now + 1,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=[view2],
            last_activity=now + 1,
            pending_lookups=0,
        )
        with mock.patch.object(
            apps_page, "_render_apps", wraps=apps_page._render_apps
        ) as render:
            self.controller._on_snapshot(snap2)
            _pump(self.app, 180)
            self.assertFalse(render.called)
        self.assertIs(apps_page._cards[key], card)
        self.assertIs(apps_page._children_by_key.get(key), children)
        labels = [lbl.text() for lbl in children.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("GitHub" in text for text in labels), labels)

    def test_auto_resolved_request_quietly_updates_without_pending_changed(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        _pump(self.app, 100)
        emissions = []
        self.controller.pending_changed.connect(lambda *_args: emissions.append(1))
        fut = daemon.send_askrule(
            make_connection("/usr/bin/curl", "127.0.0.1")
        )
        _wait_until(
            self.app,
            fut.done,
            message="loopback request was not auto-allowed",
        )
        rule = fut.result(timeout=1)
        self.assertEqual(rule.action, ACTION_ALLOW)
        self.assertEqual(rule.duration, DURATION_ONCE)
        _pump(self.app, 200)
        self.assertEqual(emissions, [])
        self.assertEqual(self.controller.auto_decisions()[-1].code, "loopback")

    def test_transient_pending_request_does_not_flash_notification_popup(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        with mock.patch.object(
            self.window, "_notify_pending_groups"
        ) as notify:
            fut = daemon.send_askrule(
                make_connection("firefox", "example.com")
            )
            _wait_until(self.app, lambda: len(self.controller.pending) == 1)
            _pump(self.app, 80)
            fut.cancel()
            _wait_until(self.app, lambda: len(self.controller.pending) == 0)
            _pump(self.app, 360)
            self.assertFalse(notify.called)

        with mock.patch.object(
            self.window, "_notify_pending_groups"
        ) as notify:
            fut2 = daemon.send_askrule(
                make_connection("firefox", "example.com")
            )
            _wait_until(self.app, lambda: len(self.controller.pending) == 1)
            _pump(self.app, 420)
            self.assertTrue(notify.called)
            tokens = self.controller.pending_groups()[0].tokens
            self.assertTrue(
                self.controller.resolve_pending(
                    tokens, "deny", DURATION_ONCE
                ).ok
            )
            _wait_until(self.app, fut2.done)
            fut2.result(timeout=1)


class PagePolishTests(_GuiTestBase):
    def _inject(self, conns, when=None):
        now = time.time() if when is None else when
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=conns,
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 160)

    def test_empty_state_transition_and_search_overrides_collapse(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        page = self.window.activity_page
        page._filter_buttons["blocked"].click()
        _pump(self.app, 100)
        self._inject([])
        self.assertIn("Quiet", page._empty_label.text())
        allowed = _make_view(
            key_suffix="polish-allowed",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=53001,
        )
        self._inject([allowed])
        self.assertIn("No connections match", page._empty_label.text())
        # Back to all, collapse all, then search must reveal matching rows.
        page._filter_buttons["all"].click()
        _pump(self.app, 100)
        page.collapse_all_btn.click()
        _pump(self.app, 80)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertFalse(any(r.isVisible() for r in rows))
        page.set_search("93.184.216.34")
        _pump(self.app, 100)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].isVisible())


class HardeningUiTests(_GuiTestBase):
    def _inject(self, conns, when=None):
        now = time.time() if when is None else when
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON (daemon+UI)",
            connections=list(conns),
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 160)

    @staticmethod
    def _dest(plain, host="93.184.216.34"):
        return nm.DestinationInfo(
            host=host,
            category="public",
            category_label="",
            whois_state="ok",
            owner=plain,
            country_code="US",
            country="United States",
            asn="AS64500",
            plain=plain,
        )

    def test_settings_uncheck_undo_restores_all_duplicate_presets(self):
        base = build_service_block_rule(SERVICE_BY_KEY["google"])
        duplicate = clone(base)
        duplicate.name = "block-major-google-1"
        duplicate.created = base.created + 1
        self.daemon = MockDaemon(
            self.socket_uri, rules=[base, duplicate], log=lambda _m: None
        )
        self.daemon.start()
        _wait_until(
            self.app,
            lambda: self.controller.connected and self.controller.protected,
        )
        expected = {"block-major-google", "block-major-google-1"}
        _wait_until(
            self.app,
            lambda: expected <= {r.name for r in self.controller.rules},
        )
        self.window._select_page(3)
        _pump(self.app, 140)
        settings = self.window.settings_page
        _wait_until(
            self.app, lambda: settings.service_checks["google"].isChecked()
        )
        settings.service_checks["google"].click()
        _wait_until(
            self.app,
            lambda: not any(
                r.name.startswith("block-major-google")
                for r in self.controller.rules
            ),
        )
        _wait_until(
            self.app,
            lambda: not any(
                name.startswith("block-major-google")
                for name in self.daemon.rules_snapshot()
            ),
        )
        _wait_until(
            self.app,
            lambda: "Unblocked Google & YouTube" in self.window.toast.label.text(),
        )
        self.assertTrue(self.window.toast.undo_button.isVisible())
        self.window.toast.undo_button.click()
        _wait_until(
            self.app,
            lambda: expected <= {r.name for r in self.controller.rules},
        )
        _wait_until(
            self.app,
            lambda: expected <= set(self.daemon.rules_snapshot()),
        )
        _wait_until(
            self.app, lambda: settings.service_checks["google"].isChecked()
        )

    def test_app_card_redundant_choice_click_is_a_no_op(self):
        data = {
            "key": "/usr/lib/firefox/firefox",
            "identifier": "/usr/lib/firefox/firefox",
            "icon_ident": "/usr/lib/firefox/firefox",
            "args": [],
            "name": "Firefox",
            "description": "Test app",
            "rules": [],
            "live": [],
            "pending_count": 0,
            "state": "allowed",
        }
        card = AppCard(data)
        emitted = []
        card.master_requested.connect(lambda *args: emitted.append(args))
        card._buttons["allowed"].click()
        self.assertEqual(emitted, [])
        self.assertTrue(card._buttons["allowed"].isChecked())
        card._buttons["blocked"].click()
        self.assertEqual(emitted, [("/usr/lib/firefox/firefox", "blocked")])
        # Ask-me is also a no-op when the app is already waiting.
        waiting_data = dict(data, state="waiting")
        waiting = AppCard(waiting_data)
        waiting_emitted = []
        waiting.master_requested.connect(
            lambda *args: waiting_emitted.append(args)
        )
        waiting._buttons["waiting"].click()
        self.assertEqual(waiting_emitted, [])

    def test_decision_dialog_refreshes_live_tokens_after_duplicate_cancel(self):
        daemon = self.connect_daemon()
        future_1 = daemon.send_askrule(make_connection("firefox", "example.com"))
        future_2 = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 2)
        _wait_until(self.app, lambda: len(self.controller.pending_groups()) == 1)
        page = self.window.activity_page
        dialog = page.open_decision_dialog()
        _pump(self.app, 100)
        self.assertIsNotNone(dialog)
        self.assertEqual(dialog.group.count, 2)
        self.assertIn("tried 2 times", dialog._title_label.text())

        future_2.cancel()
        _wait_until(
            self.app,
            lambda: len(self.controller.pending_groups()) == 1
            and self.controller.pending_groups()[0].count == 1,
        )
        _wait_until(self.app, lambda: dialog.group.count == 1)
        remaining_token = self.controller.pending[0].token
        self.assertEqual(list(dialog.group.tokens), [remaining_token])
        self.assertIn("wants to connect", dialog._title_label.text())
        dialog._allow_once.click()
        rule = future_1.result(timeout=5.0)
        self.assertEqual(rule.action, ACTION_ALLOW)
        self.assertEqual(rule.duration, DURATION_ONCE)
        _wait_until(self.app, lambda: len(self.controller.pending) == 0)
        self.assertNotIn(
            "Couldn't complete decision", self.window.toast.label.text()
        )

    def test_inspector_resolves_all_matching_pending_groups(self):
        daemon = self.connect_daemon()
        future_dns = daemon.send_askrule(
            make_connection("firefox", "example.com")
        )
        future_ip = daemon.send_askrule(
            make_connection("firefox", "93.184.216.34")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 2)
        _wait_until(
            self.app, lambda: len(self.controller.pending_groups()) == 2
        )
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        view = _make_view(
            key_suffix="multi-pending-inspector",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=55100,
        )
        self._inject([view])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(self.controller.pending_group_tokens_for_view(rows[0].view)), 2)
        rows[0].clicked.emit(rows[0].view)
        _pump(self.app, 140)
        buttons = {
            b.text(): b
            for b in page.inspector.findChildren(QtWidgets.QPushButton)
        }
        buttons["Allow once"].click()
        for future in (future_dns, future_ip):
            rule = future.result(timeout=5.0)
            self.assertEqual(rule.action, ACTION_ALLOW)
            self.assertEqual(rule.duration, DURATION_ONCE)
        _wait_until(self.app, lambda: len(self.controller.pending) == 0)
        self.assertEqual(
            sorted(r.name for r in self.controller.rules),
            ["allow-firefox", "deny-krunner"],
        )

    def test_pending_search_empty_state_stays_visible_and_clears(self):
        daemon = self.connect_daemon()
        future = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 120)
        self.window._select_page(0)
        _pump(self.app, 120)
        page = self.window.activity_page
        page.set_search("no-such-pending-zzz")
        _pump(self.app, 120)
        self.assertTrue(page.pending_scroll.isVisible())
        self.assertEqual(page._pending_cards, [])
        labels = [
            lbl.text()
            for lbl in page.pending_holder.findChildren(QtWidgets.QLabel)
        ]
        self.assertTrue(
            any("No waiting requests match your search." in t for t in labels)
        )
        page.set_search("")
        _pump(self.app, 120)
        self.assertTrue(page.pending_scroll.isVisible())
        self.assertEqual(len(page._pending_cards), 1)
        future.cancel()
        _wait_until(self.app, lambda: len(self.controller.pending) == 0)

    def test_apps_expanded_destination_refreshes_and_collapsed_reuses_card(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        self.window._select_page(1)
        _pump(self.app, 120)
        page = self.window.apps_page

        def firefox_card():
            return next(
                c
                for c in page.findChildren(QtWidgets.QFrame, "AppCard")
                if c.app_data["name"] == "Firefox"
            )

        def visible_child_labels():
            children = [
                c
                for c in page.findChildren(QtWidgets.QWidget, "AppTreeChildren")
                if c.isVisible()
            ]
            return [
                lbl.text() for c in children for lbl in c.findChildren(QtWidgets.QLabel)
            ]

        view_a = _make_view(
            key_suffix="apps-refresh-a",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=54101,
            destination=self._dest("Site A"),
        )
        self._inject([view_a])
        self.window._select_page(1)
        _pump(self.app, 100)
        card = firefox_card()
        card.expand_button.click()
        _pump(self.app, 140)
        self.assertTrue(any("Site A" in t for t in visible_child_labels()))
        firefox_card().expand_button.click()
        _pump(self.app, 140)
        collapsed_card = firefox_card()
        self.assertFalse(collapsed_card.expanded)

        view_b = _make_view(
            key_suffix="apps-refresh-b",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="198.51.100.7",
            local_port=54102,
            destination=self._dest("Site B", host="198.51.100.7"),
        )
        self._inject([view_a, view_b])
        card_after = firefox_card()
        self.assertIs(card_after, collapsed_card)
        self.assertIn("2 active", card_after._subtitle_label.text())

        card_after.expand_button.click()
        _pump(self.app, 140)
        labels = visible_child_labels()
        self.assertTrue(any("Site A" in t for t in labels))
        self.assertTrue(any("Site B" in t for t in labels))

        view_b_moved = _make_view(
            key_suffix="apps-refresh-b",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="198.51.100.8",
            local_port=54102,
            destination=self._dest("Site C", host="198.51.100.8"),
        )
        self._inject([view_a, view_b_moved])
        labels = visible_child_labels()
        self.assertTrue(any("Site C" in t for t in labels))
        self.assertFalse(any("Site B" in t for t in labels))

    def test_inspector_readonly_row_no_crash_and_single_flight_busy(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        outbound_a = _make_view(
            key_suffix="inspector-out-a",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=55301,
        )
        outbound_c = _make_view(
            key_suffix="inspector-out-c",
            app_path="/usr/bin/curl",
            app_name="curl",
            remote_host="93.184.216.35",
            local_port=55302,
        )
        inbound = _make_view(
            key_suffix="inspector-in",
            app_path="/usr/bin/sshd",
            app_name="sshd",
            remote_host="10.0.0.9",
            local_port=22,
            inbound=True,
            direction="Receiving",
        )
        self._inject([outbound_a, outbound_c, inbound])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")

        def row_for(path):
            return next(r for r in rows if r.view.app_path == path)

        # Open an outbound row so the drawer creates action buttons.
        row_for("/usr/lib/firefox/firefox").clicked.emit(
            row_for("/usr/lib/firefox/firefox").view
        )
        _pump(self.app, 140)
        self.assertTrue(
            any(
                b.text() == "Allow once"
                for b in page.inspector.findChildren(QtWidgets.QPushButton)
            )
        )
        # Switch to an inbound/read-only row; process deferred deletes and
        # force inspector refreshes/busy toggles to ensure no dead widgets.
        row_for("/usr/bin/sshd").clicked.emit(row_for("/usr/bin/sshd").view)
        _pump(self.app, 160)
        self.assertFalse(
            any(
                b.text() == "Allow once"
                for b in page.inspector.findChildren(QtWidgets.QPushButton)
            )
        )
        page.inspector.set_busy(True, inbound.key)
        page.inspector.set_busy(False)
        page._refresh_inspector(inbound, force=True)
        _pump(self.app, 80)

        # Single-flight: a decision on one row disables another row's actions
        # until the in-flight operation completes.
        calls = []
        original = self.controller.add_rule_from_connection_async

        def fake_add(connection_like, action, duration, scope, callback=None):
            calls.append((action, duration, scope, callback))

        self.controller.add_rule_from_connection_async = fake_add
        try:
            rows = page.conn_holder.findChildren(
                QtWidgets.QFrame, "ConnectionRow"
            )
            row_for("/usr/lib/firefox/firefox").clicked.emit(
                row_for("/usr/lib/firefox/firefox").view
            )
            _pump(self.app, 120)
            buttons = {
                b.text(): b
                for b in page.inspector.findChildren(QtWidgets.QPushButton)
            }
            buttons["Allow once"].click()
            self.assertEqual(len(calls), 1)
            self.assertTrue(page._inspector_busy)
            row_for("/usr/bin/curl").clicked.emit(
                row_for("/usr/bin/curl").view
            )
            _pump(self.app, 120)
            buttons = {
                b.text(): b
                for b in page.inspector.findChildren(QtWidgets.QPushButton)
            }
            self.assertFalse(buttons["Allow once"].isEnabled())
            page.inspector._emit_decision(
                outbound_c, "allow", DURATION_ALWAYS, "app"
            )
            self.assertEqual(len(calls), 1)
            # Finishing the first operation re-enables the new row's buttons.
            calls[0][3](SimpleNamespace(ok=False, error="test stop"))
            _pump(self.app, 120)
            self.assertFalse(page._inspector_busy)
            buttons = {
                b.text(): b
                for b in page.inspector.findChildren(QtWidgets.QPushButton)
            }
            self.assertTrue(buttons["Allow once"].isEnabled())
        finally:
            self.controller.add_rule_from_connection_async = original

    def test_inspector_always_allow_with_multiple_pending_groups_creates_one_rule(self):
        daemon = self.connect_daemon()
        before = {r.name for r in self.controller.rules}
        future_dns = daemon.send_askrule(
            make_connection("firefox", "example.com")
        )
        future_ip = daemon.send_askrule(
            make_connection("firefox", "93.184.216.34")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 2)
        _wait_until(
            self.app, lambda: len(self.controller.pending_groups()) == 2
        )
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        view = _make_view(
            key_suffix="multi-pending-always",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=55400,
        )
        self._inject([view])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        rows[0].clicked.emit(rows[0].view)
        _pump(self.app, 140)
        buttons = {
            b.text(): b
            for b in page.inspector.findChildren(QtWidgets.QPushButton)
        }
        buttons["Always allow"].click()
        rule_dns = future_dns.result(timeout=5.0)
        rule_ip = future_ip.result(timeout=5.0)
        self.assertEqual(rule_dns.action, ACTION_ALLOW)
        self.assertEqual(rule_ip.action, ACTION_ALLOW)
        self.assertEqual(
            {rule_dns.duration, rule_ip.duration},
            {DURATION_ALWAYS, DURATION_ONCE},
        )
        self.assertNotEqual(rule_dns.name, rule_ip.name)
        persistent = rule_dns if rule_dns.duration == DURATION_ALWAYS else rule_ip
        _wait_until(
            self.app, lambda: len(self.controller.pending) == 0
        )
        _wait_until(
            self.app,
            lambda: any(
                r.name == persistent.name for r in self.controller.rules
            ),
        )
        after = {r.name for r in self.controller.rules}
        self.assertEqual(after - before, {persistent.name})

    def test_apps_system_row_keeps_normal_cards_in_place(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        self.window._select_page(1)
        _pump(self.app, 120)
        page = self.window.apps_page
        view_firefox = _make_view(
            key_suffix="system-inplace-ff",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=55601,
            destination=self._dest("Site A"),
        )
        system_view = _make_view(
            key_suffix="system-inplace-bg",
            app_path="",
            app_name="Background process",
            process_pid=111,
            remote_host="93.184.216.40",
            local_port=55602,
            destination=self._dest("Site S", host="93.184.216.40"),
        )
        self._inject([view_firefox, system_view])
        self.window._select_page(1)
        _pump(self.app, 120)
        card_before = next(
            c
            for c in page.findChildren(QtWidgets.QFrame, "AppCard")
            if c.app_data["name"] == "Firefox"
        )
        # A second Firefox connection changes the app signature; the system
        # row remains, so the rendered order (normal then system) must still
        # allow in-place updates of the existing card.
        view_firefox_2 = _make_view(
            key_suffix="system-inplace-ff2",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="198.51.100.9",
            local_port=55603,
            destination=self._dest("Site B", host="198.51.100.9"),
        )
        self._inject([view_firefox, view_firefox_2, system_view])
        card_after = next(
            c
            for c in page.findChildren(QtWidgets.QFrame, "AppCard")
            if c.app_data["name"] == "Firefox"
        )
        self.assertIs(card_after, card_before)
        self.assertIn("2 active", card_after._subtitle_label.text())

    def test_ping_with_version_refreshes_status_ui(self):
        daemon = self.connect_daemon()
        self.assertEqual(self.controller.daemon_version(), "1.6.9")
        stub = daemon._require_stub()
        reply = stub.Ping(
            ui_pb2.PingRequest(
                id=77,
                stats=ui_pb2.Statistics(daemon_version="1.6.10"),
            ),
            timeout=5.0,
        )
        self.assertEqual(reply.id, 77)
        _wait_until(
            self.app, lambda: self.controller.daemon_version() == "1.6.10"
        )
        _wait_until(
            self.app,
            lambda: self.window.sidebar_daemon.text() == "OpenSnitch 1.6.10",
        )

    def test_activity_connection_churn_reuses_header_and_updates_row_status(self):
        self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 100)
        self.window._select_page(0)
        _pump(self.app, 100)
        page = self.window.activity_page
        view_1 = _make_view(
            key_suffix="churn-1",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=55201,
            destination=self._dest("Site One"),
        )
        self._inject([view_1])
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        self.assertEqual(len(headers), 1)
        header_before = headers[0]
        header_before.toggled.emit(header_before.group_key)
        _pump(self.app, 120)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        row_before = rows[0]

        # Connection churn: same app group, different connection key.
        view_2 = _make_view(
            key_suffix="churn-2",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.36",
            local_port=55202,
            destination=self._dest("Site Two", host="93.184.216.36"),
        )
        self._inject([view_2])
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(headers), 1)
        self.assertEqual(len(rows), 1)
        self.assertIs(headers[0], header_before)
        self.assertIsNot(rows[0], row_before)
        self.assertIn("Site Two", rows[0]._bottom_label.full_text())
        row_before_status = rows[0]

        # Same row key, but its permission status changed: update in place.
        result = self.server.service.toggle_rule("allow-firefox", False)
        self.assertTrue(result.ok, result.error)
        _wait_until(
            self.app,
            lambda: self.controller.permission_status(view_2)
            == ("No permission", "neutral"),
        )
        _pump(self.app, 120)
        headers = page.conn_holder.findChildren(QtWidgets.QFrame, "AppTreeHeader")
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(headers), 1)
        self.assertEqual(len(rows), 1)
        self.assertIs(headers[0], header_before)
        self.assertIs(rows[0], row_before_status)
        self.assertEqual(rows[0]._status_label, "No permission")
        self.assertEqual(rows[0]._status_badge.text(), "No permission")

    def test_lookup_helper_permissions_are_auto_created_as_visible_rules(self):
        self.controller.worker.resolver.enabled = True
        mapping = {"whois": "/usr/bin/whois", "getent": "/usr/bin/getent"}
        with mock.patch(
            "gatekeeper.netcommon.trusted_helper_path",
            side_effect=lambda name: mapping.get(name),
        ), mock.patch(
            "gatekeeper.gui.controller._trusted_helper_path",
            side_effect=lambda name: mapping.get(name),
        ):
            daemon = self.connect_daemon()

            def controller_helper_rules():
                found = set()
                for rule in self.controller.rules:
                    for op in flatten_operators(rule.operator):
                        if (
                            op.operand == OPERAND_PROCESS_PATH
                            and op.data in mapping.values()
                        ):
                            found.add(
                                (
                                    op.data,
                                    rule.action,
                                    rule.duration,
                                    rule.enabled,
                                )
                            )
                return found

            _wait_until(
                self.app,
                lambda: len(controller_helper_rules()) == 2,
                message="lookup helper permissions were not created",
            )
            found = controller_helper_rules()
            self.assertEqual(
                {path for path, *_ in found},
                {"/usr/bin/whois", "/usr/bin/getent"},
            )
            for _path, action, duration, enabled in found:
                self.assertEqual(action, ACTION_ALLOW)
                self.assertEqual(duration, DURATION_ALWAYS)
                self.assertTrue(enabled)

            def daemon_helper_paths():
                paths = set()
                for rule in daemon.rules_snapshot().values():
                    for op in flatten_operators(rule.operator):
                        if (
                            op.operand == OPERAND_PROCESS_PATH
                            and op.data in mapping.values()
                        ):
                            paths.add(op.data)
                return paths

            _wait_until(self.app, lambda: len(daemon_helper_paths()) == 2)
            # They are ordinary permissions visible on the Permissions page.
            self.window._select_page(2)
            _pump(self.app, 140)
            labels = [
                lbl.text()
                for lbl in self.window.permissions_page.findChildren(
                    QtWidgets.QLabel
                )
            ]
            joined = "\n".join(labels).lower()
            self.assertIn("whois", joined)
            self.assertIn("getent", joined)


class ThemeAndTelemetryIntegrationTests(_GuiTestBase):
    def test_theme_picker_applies_live_and_persists(self):
        from gatekeeper.gui import theme as theme_mod

        self.addCleanup(lambda: theme_mod.apply_theme(self.app, "auto"))
        self.window._select_page(3)
        _pump(self.app, 120)
        settings_page = self.window.settings_page
        self.assertIn("auto", settings_page._theme_tiles)
        for tid in ("obsidian", "midnight", "ultraviolet", "phosphor", "amber", "arctic"):
            self.assertIn(tid, settings_page._theme_tiles)
        self.assertTrue(settings_page._theme_tiles["auto"].isChecked())

        settings_page._theme_tiles["obsidian"].click()
        _pump(self.app, 140)
        self.assertEqual(self.settings.value("ui/theme"), "obsidian")
        self.assertEqual(theme_mod.active_theme(), "obsidian")
        self.assertTrue(settings_page._theme_tiles["obsidian"].isChecked())
        self.assertFalse(settings_page._theme_tiles["auto"].isChecked())
        self.assertIn("#0a0f18", self.app.styleSheet())
        self.assertIn("Obsidian Neon", self.window.toast.label.text())

        settings_page._theme_tiles["arctic"].click()
        _pump(self.app, 140)
        self.assertEqual(self.settings.value("ui/theme"), "arctic")
        self.assertEqual(theme_mod.active_theme(), "arctic")
        self.assertIn("#eef4fb", self.app.styleSheet())
        self.assertIn("Arctic Glass", self.window.toast.label.text())

        # Switching back to automatic restores palette-following mode.
        settings_page._theme_tiles["auto"].click()
        _pump(self.app, 120)
        self.assertEqual(self.settings.value("ui/theme"), "auto")
        self.assertEqual(theme_mod.active_theme(), "auto")

    def test_header_and_sidebar_telemetry_update(self):
        live_a = _make_view(
            key_suffix="tele-a",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            remote_host="142.250.72.14",
            remote_port=443,
            tx_bps=18340.0,
            rx_bps=312000.0,
        )
        live_b = _make_view(
            key_suffix="tele-b",
            app_path="/usr/bin/curl",
            app_name="curl",
            remote_host="140.82.112.3",
            remote_port=443,
            tx_bps=0.0,
            rx_bps=0.0,
        )
        listen = _make_view(
            key_suffix="tele-listen",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            remote_host="0.0.0.0",
            remote_port=0,
            listening=True,
            direction="Info only",
        )
        snap = SimpleNamespace(
            connections=[live_a, live_b, listen],
            tx_bps=18340.0,
            rx_bps=312000.0,
            last_activity=time.time(),
        )
        self.window._on_snapshot_telemetry(snap)
        _pump(self.app, 80)
        telemetry = self.window.telemetry_label.text()
        self.assertIn("↑", telemetry)
        self.assertIn("↓", telemetry)
        self.assertNotEqual(telemetry, "↑ —  ↓ —")
        sidebar = self.window.sidebar_telemetry.text()
        self.assertIn("2 links", sidebar)
        self.assertIn("waiting", sidebar)
        # Listening sockets are not counted as live links.
        self.assertNotIn("3 links", sidebar)


class AutoDecisionIntegrationTests(_GuiTestBase):
    def _wait_future(self, future, timeout: float = 5.0, message: str = ""):
        _wait_until(
            self.app,
            future.done,
            timeout=timeout,
            message=message or "AskRule future did not resolve",
        )
        return future.result(timeout=1.0)

    def test_auto_mode_off_by_default_then_loopback_via_settings(self):
        daemon = self.connect_daemon()
        page = self.window.settings_page
        self.assertFalse(self.controller.auto_config.enabled)
        self.assertFalse(page.auto_enabled_check.isChecked())
        self.assertFalse(page.auto_loopback_check.isChecked())
        self.assertFalse(page.auto_standard_check.isChecked())
        self.assertFalse(page.auto_learn_check.isChecked())
        self.assertFalse(page.auto_loopback_check.isEnabled())
        self.assertFalse(page.auto_learn_check.isEnabled())
        self.assertEqual(self.window.brand_sub.text(), "APP FIREWALL // LIVE")
        self.assertNotIn("auto", self.window.sidebar_telemetry.text())

        fut = daemon.send_askrule(make_connection("/usr/bin/curl", "127.0.0.1"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 250)
        self.assertFalse(fut.done())
        self.assertEqual(self.controller.auto_decisions(), [])

        page.auto_enabled_check.click()
        _pump(self.app, 100)
        self.assertTrue(self.settings.value("auto/enabled", type=bool))
        self.assertTrue(page.auto_loopback_check.isEnabled())
        self.assertIn("Auto-allow on", self.window.toast.label.text())
        # Loopback must be explicitly enabled (children default off).
        self.assertFalse(page.auto_loopback_check.isChecked())
        _pump(self.app, 200)
        self.assertFalse(fut.done())
        page.auto_loopback_check.click()
        _pump(self.app, 100)
        self.assertTrue(self.settings.value("auto/loopback", type=bool))
        rule = self._wait_future(fut, message="loopback request was not auto-allowed")
        self.assertEqual(rule.action, ACTION_ALLOW)
        self.assertEqual(rule.duration, DURATION_ONCE)
        _pump(self.app, 250)
        self.assertEqual(self.controller.pending, [])
        self.assertEqual(self.controller.service.pending_count(), 0)
        # One-time only: no saved permission and no notification traffic.
        self.assertEqual(
            sorted(r.name for r in self.controller.rules),
            ["allow-firefox", "deny-krunner"],
        )
        self.assertEqual(daemon.notifications_snapshot(), [])
        records = self.controller.auto_decisions()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].code, "loopback")
        self.assertEqual(records[0].count, 1)
        self.assertIn("stays on this computer", records[0].reason)
        self.assertEqual(self.window.brand_sub.text(), "APP FIREWALL // AUTO-ALLOW")
        self.assertIn("auto", self.window.sidebar_telemetry.text())
        self.assertTrue(self.window.activity_page.auto_box.isVisible())
        self.assertIn(
            "Loopback connection", self.window.activity_page.auto_label.text()
        )
        self.assertIn("Auto-allowed 1 connection", page.auto_summary.text())
        self.assertIn("curl", page.auto_summary.text())
        self.assertTrue(page.auto_clear_log_btn.isEnabled())
        self.assertNotIn("Allowed curl once", self.window.toast.label.text())

        page.auto_enabled_check.click()
        _pump(self.app, 120)
        self.assertFalse(self.settings.value("auto/enabled", type=bool))
        self.assertEqual(self.window.brand_sub.text(), "APP FIREWALL // LIVE")
        self.assertFalse(page.auto_loopback_check.isEnabled())
        self.assertNotIn("auto", self.window.sidebar_telemetry.text())

        page.auto_clear_log_btn.click()
        _pump(self.app, 100)
        self.assertEqual(self.controller.auto_decisions(), [])
        self.assertFalse(self.window.activity_page.auto_box.isVisible())
        self.assertEqual(self.window.activity_page.auto_label.toolTip(), "")
        self.assertIn("Automatic-decision log cleared", self.window.toast.label.text())

    def test_auto_allow_respects_blocks_trust_and_class_toggles(self):
        daemon = self.connect_daemon()
        self.controller.set_auto_config(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
        )
        _pump(self.app, 100)

        # An existing Block permission always wins over loopback auto-allow.
        fut_blocked = daemon.send_askrule(make_connection("krunner", "127.0.0.1"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 300)
        self.assertFalse(fut_blocked.done())
        self.assertEqual(self.controller.auto_decisions(), [])
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(
                tokens, "deny", DURATION_ONCE
            ).ok
        )
        self._wait_future(fut_blocked)
        _pump(self.app, 100)

        # Curated standard system daemon in a trusted path is auto-allowed once.
        # User-invocable package managers such as apt-get are intentionally not
        # in the daemon allowlist.
        trusted = lambda path: path.startswith(("/usr/bin/", "/usr/lib/"))
        with mock.patch(
            "gatekeeper.autopolicy.is_trusted_system_executable",
            side_effect=trusted,
        ):
            fut_dns = daemon.send_askrule(
                make_connection("/usr/bin/systemd-resolved", "dns.example")
            )
            rule_dns = self._wait_future(
                fut_dns, message="standard process was not auto-allowed"
            )
        self.assertEqual(rule_dns.action, ACTION_ALLOW)
        self.assertEqual(rule_dns.duration, DURATION_ONCE)
        _pump(self.app, 150)
        self.assertEqual(self.controller.auto_decisions()[-1].code, "standard_process")
        self.assertIn(
            "DNS resolver", self.controller.auto_decisions()[-1].reason
        )

        # Same basename from an untrusted directory stays waiting.
        fut_bad = daemon.send_askrule(
            make_connection("/tmp/systemd-resolved", "dns.example")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 300)
        self.assertFalse(fut_bad.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        self._wait_future(fut_bad)
        _pump(self.app, 80)

        # An ordinary app connecting to a remote host still waits.  Allow
        # once with learning off must not create a learned entry.
        fut_curl = daemon.send_askrule(
            make_connection("/usr/bin/curl", "example.com")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 300)
        self.assertFalse(fut_curl.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(
                tokens, "allow", DURATION_ONCE
            ).ok
        )
        self._wait_future(fut_curl)
        _pump(self.app, 100)
        self.assertEqual(self.controller.learned_allows(), [])

        # Disabling the standard-process class stops auto-allowing it.
        self.controller.set_auto_config(allow_standard_processes=False)
        _pump(self.app, 100)
        with mock.patch(
            "gatekeeper.autopolicy.is_trusted_system_executable",
            side_effect=trusted,
        ):
            fut_dns2 = daemon.send_askrule(
                make_connection("/usr/bin/systemd-resolved", "dns.example")
            )
            _wait_until(self.app, lambda: len(self.controller.pending) == 1)
            _pump(self.app, 250)
            self.assertFalse(fut_dns2.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        self._wait_future(fut_dns2)
        _pump(self.app, 80)

        # Disabling the loopback class stops auto-allowing loopback too.
        self.controller.set_auto_config(allow_loopback=False)
        _pump(self.app, 100)
        fut_loop = daemon.send_askrule(
            make_connection("/usr/bin/curl", "127.0.0.1")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 250)
        self.assertFalse(fut_loop.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        self._wait_future(fut_loop)

    def test_learning_from_allow_once_persists_masks_and_can_forget(self):
        daemon = self.connect_daemon()
        page = self.window.settings_page
        self.controller.set_auto_config(enabled=True, learn=True)
        _pump(self.app, 120)
        self.assertTrue(page.auto_learn_check.isChecked())
        self.assertTrue(page.auto_learn_check.isEnabled())

        fut = daemon.send_askrule(
            make_connection("/opt/firefox/firefox-bin", "example.com")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 200)
        self.assertFalse(fut.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(
                tokens, "allow", DURATION_ONCE, scope="host"
            ).ok
        )
        self._wait_future(fut)
        _pump(self.app, 250)
        learned = self.controller.learned_allows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].app_path, "/opt/firefox/firefox-bin")
        self.assertEqual(
            (learned[0].destination, learned[0].port, learned[0].protocol),
            ("example.com", 443, "tcp"),
        )
        stored = self.settings.value("auto/learned", "")
        self.assertIn("example.com", stored)
        self.assertIn("example.com:443", page.auto_summary.text())
        self.assertIn("Learned:", page.auto_summary.text())
        self.assertTrue(page.auto_forget_btn.isEnabled())
        self.assertEqual(page.auto_forget_btn.text(), "Forget learned (1)")

        # Same exact app + destination is now auto-allowed as learned.
        fut2 = daemon.send_askrule(
            make_connection("/opt/firefox/firefox-bin", "example.com")
        )
        rule2 = self._wait_future(
            fut2, message="learned app/destination was not auto-allowed"
        )
        self.assertEqual(rule2.action, ACTION_ALLOW)
        self.assertEqual(rule2.duration, DURATION_ONCE)
        _pump(self.app, 200)
        self.assertEqual(self.controller.auto_decisions()[-1].code, "learned")
        self.assertIn(
            "Learned from your earlier Allow once decision",
            page.auto_summary.text(),
        )

        # A different destination is not covered by the learned entry.
        fut3 = daemon.send_askrule(
            make_connection("/opt/firefox/firefox-bin", "example.org")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 250)
        self.assertFalse(fut3.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        self._wait_future(fut3)
        _pump(self.app, 80)

        # Always allow creates a visible OpenSnitch rule, not a learned entry.
        fut4 = daemon.send_askrule(
            make_connection("/opt/firefox/firefox-bin", "example.net")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(
                tokens, "allow", DURATION_ALWAYS
            ).ok
        )
        self._wait_future(fut4)
        _pump(self.app, 200)
        self.assertEqual(len(self.controller.learned_allows()), 1)

        # Privacy mask hides destinations in the auto audit and Settings.
        self.controller.set_mask(True)
        _pump(self.app, 120)
        self.assertIn("Hidden destination", page.auto_summary.text())
        self.assertNotIn("example.com", page.auto_summary.text())
        self.assertIn(
            "Hidden destination", self.window.activity_page.auto_label.text()
        )
        self.assertIn(
            "Hidden destination",
            self.window.activity_page.auto_label.toolTip(),
        )
        self.assertNotIn(
            "example.com", self.window.activity_page.auto_label.toolTip()
        )
        self.controller.set_mask(False)
        _pump(self.app, 120)
        self.assertIn("example.com", page.auto_summary.text())

        # A fresh controller instance reloads settings and learned entries.
        from gatekeeper.gui.controller import GatekeeperController

        new_sock = f"unix://{self.tempdir.name}/osui2.sock"
        bridge2 = CoreBridge()
        server2 = GatekeeperServer(new_sock, event_sink=bridge2.emit_event)
        server2.start()
        try:
            controller2 = GatekeeperController(
                server2.service,
                bridge2,
                new_sock,
                settings=self.settings,
                whois_enabled=False,
                sample_interval=0.5,
            )
            try:
                self.assertTrue(controller2.auto_config.enabled)
                self.assertTrue(controller2.auto_config.learn)
                self.assertEqual(
                    [entry.key for entry in controller2.learned_allows()],
                    [learned[0].key],
                )
            finally:
                controller2.shutdown()
        finally:
            server2.stop()
        _pump(self.app, 80)

        page.auto_forget_btn.click()
        _pump(self.app, 100)
        self.assertEqual(self.controller.learned_allows(), [])
        self.assertIn("0 learned allows", page.auto_summary.text())
        self.assertFalse(page.auto_forget_btn.isEnabled())
        self.assertEqual(json.loads(self.settings.value("auto/learned")), [])
        self.assertIn("Forgot 1 learned allow", self.window.toast.label.text())

        # Once forgotten, the same connection waits for an explicit decision.
        fut5 = daemon.send_askrule(
            make_connection("/opt/firefox/firefox-bin", "example.com")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 250)
        self.assertFalse(fut5.done())
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        self._wait_future(fut5)


class NetworkPageTests(_GuiTestBase):
    def _net_snapshot(self, now, views):
        return nm.Snapshot(
            timestamp=now,
            hostname="mx",
            ifaces=["eth0"],
            rx_bps=2_880_000.0,
            tx_bps=640_000.0,
            rx_total=415_326_000,
            tx_total=118_800_000,
            osn_status="ON (daemon+UI)",
            connections=list(views),
            last_activity=now,
            pending_lookups=0,
        )

    @staticmethod
    def _net_view(
        suffix,
        *,
        category,
        proto="tcp",
        state="ESTAB",
        local_host="10.77.0.1",
        local_port=50000,
        remote_host="93.184.216.34",
        remote_port=443,
        app_path="/opt/firefox/firefox-bin",
        app_name="Firefox",
        owner="GitHub, Inc.",
        plain=None,
        category_label="",
        service_label="HTTPS",
        purpose="TLS-encrypted web/API traffic",
        inbound=False,
        listening=False,
        direction="Sending",
        tx=0.0,
        rx=0.0,
        now=None,
    ):
        now = time.time() if now is None else now
        if category in ("loopback",) or remote_host in ("127.0.0.1", "::1"):
            dest_category = "loopback"
        elif owner:
            dest_category = "public"
        else:
            dest_category = "private"
        dest = nm.DestinationInfo(
            host=remote_host,
            category=dest_category,
            category_label=category_label
            or ("loopback (this machine)" if dest_category == "loopback" else ""),
            whois_state="ok",
            owner=owner or "",
            country_code="US" if owner else "",
            country="United States" if owner else "",
            asn="AS36459" if owner else "",
            plain=plain
            or (f"{owner} — United States" if owner else "This computer"),
        )
        base = _make_view(
            key_suffix=f"net-{suffix}",
            app_path=app_path,
            app_name=app_name,
            remote_host=remote_host,
            remote_port=remote_port,
            local_port=local_port,
            destination=dest,
            service_label=service_label,
            service_purpose=purpose,
            direction=direction,
            inbound=inbound,
            listening=listening,
            now=now,
            tx_bps=tx,
            rx_bps=rx,
        )
        fields = {
            "protocol": proto,
            "src_ip": local_host,
            "src_port": local_port,
            "dst_ip": remote_host,
            "dst_host": "",
            "dst_port": remote_port,
            "user_id": 1000,
            "process_id": base.process_pid,
            "process_path": app_path,
            "process_command": app_path,
        }
        return replace(
            base,
            key=(
                proto,
                state,
                local_host,
                str(local_port),
                remote_host,
                str(remote_port),
                f"net-{suffix}",
            ),
            proto=proto,
            state=state,
            local_host=local_host,
            local_port=local_port,
            remote_host=remote_host,
            remote_port=remote_port,
            category=category,
            direction=direction,
            is_inbound=inbound,
            is_listening=listening,
            is_loopback=bool(
                local_host in ("127.0.0.1", "::1")
                and remote_host in ("127.0.0.1", "::1")
            ),
            fields=fields,
        )

    @staticmethod
    def _menu_chooser(prefix):
        def fake_exec(menu, _pos):
            for action in menu.actions():
                if action.isEnabled() and action.text().startswith(prefix):
                    return action
            return None

        return fake_exec

    def _sample_views(self, now=None):
        now = time.time() if now is None else now
        inbound_listen = self._net_view(
            "adb",
            category="inbound_listen",
            state="LISTEN",
            local_host="127.0.0.1",
            local_port=5037,
            remote_host="0.0.0.0",
            remote_port=0,
            app_path="/usr/bin/adb",
            app_name="ADB",
            owner=None,
            category_label="loopback (this machine)",
            plain="loopback (this machine)",
            service_label="ADB",
            purpose="Android Debug Bridge",
            inbound=True,
            listening=True,
            direction="Info only",
            now=now,
        )
        inbound_est = self._net_view(
            "inloop",
            category="inbound",
            state="ESTAB",
            local_host="127.0.0.1",
            local_port=49374,
            remote_host="127.0.0.1",
            remote_port=33452,
            app_path="/home/matt/.opencode/bin/opencode",
            app_name="OpenCode",
            owner=None,
            plain="loopback (this machine)",
            service_label="loopback IPC",
            purpose="local process-to-process connection on loopback",
            inbound=True,
            direction="Receiving",
            now=now,
        )
        outbound = self._net_view(
            "firefox",
            category="outbound",
            local_host="10.77.0.1",
            local_port=49238,
            remote_host="140.82.112.3",
            remote_port=443,
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            owner="GitHub, Inc.",
            plain="GitHub, Inc. — United States",
            tx=12000.0,
            rx=820000.0,
            now=now,
        )
        other = self._net_view(
            "udp",
            category="other",
            proto="udp",
            state="UNCONN",
            local_host="127.0.0.1",
            local_port=323,
            remote_host="0.0.0.0",
            remote_port=0,
            app_path="/usr/bin/chronyd",
            app_name="chronyd",
            owner=None,
            plain="loopback (this machine)",
            service_label="port 323",
            purpose="unregistered low/system port",
            inbound=True,
            listening=True,
            direction="Info only",
            now=now,
        )
        return inbound_listen, inbound_est, outbound, other

    def test_network_page_sections_stats_filter_search_pause_and_mask(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 80)
        # Sidebar shows Network right under Activity while page indices stay stable.
        self.assertEqual(
            [b.text() for b in self.window.nav_buttons],
            ["Activity", "Network", "Apps", "Permissions", "Settings"],
        )
        self.window.nav_buttons[1].click()
        _pump(self.app, 80)
        self.assertEqual(self.window.stack.currentIndex(), 4)
        npage = self.window.network_page
        self.assertIs(self.window.stack.currentWidget(), npage)

        now = time.time()
        views = self._sample_views(now)
        self.controller._on_snapshot(self._net_snapshot(now, views))
        _pump(self.app, 160)
        self.assertEqual(npage._stat_values["iface"].text(), "eth0")
        self.assertIn("host mx", npage._stat_subs["iface"].text())
        self.assertEqual(npage._stat_values["rx"].text(), "2.88 Mb/s")
        self.assertEqual(npage._stat_values["tx"].text(), "640.00 kb/s")
        self.assertIn("396.09 MiB", npage._stat_subs["rx"].text())
        self.assertIn("LIVE", npage._stat_values["snapshot"].text())
        self.assertIn("ON (daemon+UI)", npage._stat_subs["snapshot"].text())
        self.assertEqual(npage._section_titles["inbound"].text(), "INBOUND (2)")
        self.assertEqual(npage._section_titles["outbound"].text(), "OUTBOUND (1)")
        self.assertIn("1 listening · 1 established", npage._section_meta["inbound"].text())
        self.assertEqual(npage._section_titles["other"].text(), "UDP / OTHER (1)")
        self.assertEqual(len(npage._rows), 4)
        self.assertEqual(len(npage._section_row_keys["inbound"]), 2)
        self.assertEqual(len(npage._section_row_keys["outbound"]), 1)
        self.assertIn("(4)", npage._filter_buttons["all"].text())
        self.assertIn("(2)", npage._filter_buttons["inbound"].text())
        self.assertTrue(npage._service_notes_card.isVisibleTo(npage))
        self.assertIn("ADB: Android Debug Bridge", npage._service_notes_label.text())

        # Filter chips hide other sections and show the chosen one.
        npage._filter_buttons["outbound"].click()
        _pump(self.app, 100)
        self.assertTrue(npage._section_frames["outbound"].isHidden() is False)
        self.assertTrue(npage._section_frames["inbound"].isHidden())
        self.assertTrue(npage._section_frames["other"].isHidden())
        npage._filter_buttons["all"].click()
        _pump(self.app, 100)

        # Global search text reaches the Network page too.
        self.window.search.setText("github")
        _pump(self.app, 120)
        self.assertEqual(len(npage._rows), 1)
        self.assertIn(views[2].key, npage._rows)
        self.window.search.setText("")
        _pump(self.app, 120)
        self.assertEqual(len(npage._rows), 4)

        # Pause freezes the live display; Resume catches up to the latest sample.
        npage.pause_btn.click()
        _pump(self.app, 80)
        self.assertEqual(npage.pause_btn.text(), "Resume")
        self.assertIn("PAUSED", npage._stat_values["snapshot"].text())
        newer = self._net_snapshot(now + 2, views)
        newer.rx_bps = 9_000_000.0
        self.controller._on_snapshot(newer)
        _pump(self.app, 120)
        self.assertEqual(npage._stat_values["rx"].text(), "2.88 Mb/s")
        npage.pause_btn.click()
        _pump(self.app, 140)
        self.assertEqual(npage.pause_btn.text(), "Pause")
        self.assertEqual(npage._stat_values["rx"].text(), "9.00 Mb/s")

        with mock.patch.object(
            self.controller.worker, "request_refresh"
        ) as request_refresh:
            npage.refresh_btn.click()
            _pump(self.app, 80)
            self.assertTrue(request_refresh.called)

        # Privacy mask hides endpoints, services and owner labels everywhere.
        self.controller.set_mask(True)
        _pump(self.app, 120)
        self.assertEqual(npage._stat_subs["iface"].text(), "host hidden")
        self.assertIn("mask on", npage._stat_subs["snapshot"].text())
        self.assertTrue(npage._service_notes_card.isHidden())
        out_row = npage._rows[views[2].key]
        self.assertEqual(out_row._local_label.text(), "Hidden destination")
        self.assertEqual(out_row._remote_label.text(), "Hidden destination")
        self.assertEqual(out_row._service_label.text(), "Hidden details")
        self.assertEqual(out_row._owner_label.text(), "Hidden destination")
        self.controller.set_mask(False)
        _pump(self.app, 120)
        self.assertIn("GitHub", out_row._owner_label.text())

        # Detail drawer opens on click and shows netstat/netwatch details.
        npage._on_row_clicked(views[2].key)
        _pump(self.app, 120)
        self.assertTrue(npage.detail.isVisibleTo(npage))
        self.assertEqual(npage.detail.view.key, views[2].key)

    def test_network_right_click_blocks_app_destination_and_resolves_pending(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 80)
        now = time.time()
        views = self._sample_views(now)
        self.controller._on_snapshot(self._net_snapshot(now, views))
        self.window._select_page(4)
        _pump(self.app, 120)
        npage = self.window.network_page
        outbound = views[2]
        row = npage._rows[outbound.key]

        # Right-click -> Block app → this destination.
        with mock.patch.object(
            QtWidgets.QMenu,
            "exec_",
            new=self._menu_chooser("Block Firefox →"),
        ):
            row.context_requested.emit(
                outbound.key, QtCore.QPoint(10, 10)
            )
            _wait_until(
                self.app,
                lambda: any(
                    r.action == ACTION_DENY
                    and any(
                        op.operand == OPERAND_DEST_IP and op.data == "140.82.112.3"
                        for op in flatten_operators(r.operator)
                    )
                    for r in self.controller.rules
                ),
                message="destination block rule was not created",
            )
        rule = next(
            r
            for r in self.controller.rules
            if r.action == ACTION_DENY
            and any(
                op.operand == OPERAND_DEST_IP and op.data == "140.82.112.3"
                for op in flatten_operators(r.operator)
            )
        )
        self.assertEqual(rule.duration, DURATION_ALWAYS)
        _wait_until(
            self.app,
            lambda: "Blocked Firefox" in self.window.toast.label.text(),
            message="block toast not shown",
        )
        self.assertTrue(self.window.toast.undo_button.isVisible())
        self.window.toast.undo_button.click()
        _wait_until(
            self.app,
            lambda: all(r.name != rule.name for r in self.controller.rules),
            message="block undo did not remove the rule",
        )

        # Right-click on an Activity connection row blocks the whole app.
        self.window._select_page(0)
        _pump(self.app, 100)
        activity_row = self.window.activity_page._rows_by_key[outbound.key]
        with mock.patch.object(
            QtWidgets.QMenu,
            "exec_",
            new=self._menu_chooser("Block Firefox from using the internet"),
        ):
            activity_row.context_requested.emit(
                outbound, QtCore.QPoint(10, 10)
            )
            _wait_until(
                self.app,
                lambda: any(
                    r.action == ACTION_DENY
                    and any(
                        op.operand == OPERAND_PROCESS_PATH
                        and op.data == "/opt/firefox/firefox-bin"
                        for op in flatten_operators(r.operator)
                    )
                    for r in self.controller.rules
                ),
                message="app block rule was not created from Activity row",
            )
        _wait_until(
            self.app,
            lambda: "Blocked Firefox from using the internet"
            in self.window.toast.label.text(),
            message="app block toast not shown",
        )

        # Right-click on a row matching a pending AskRule resolves the prompt
        # with the same Block decision instead of creating an unrelated rule.
        pending_future = daemon.send_askrule(
            make_connection("/opt/firefox/firefox-bin", "example.com")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 100)
        pending_conn = self.controller.pending[0].connection
        pending_view = self._net_view(
            "pending-match",
            category="outbound",
            local_host="10.77.0.1",
            local_port=49999,
            remote_host=pending_conn.dst_ip,
            remote_port=pending_conn.dst_port,
            app_path=pending_conn.process_path,
            app_name="Firefox",
            owner="Example Corp",
            plain="Example Corp — United States",
            now=time.time(),
        )
        self.controller._on_snapshot(
            self._net_snapshot(time.time(), list(views) + [pending_view])
        )
        self.window._select_page(4)
        _pump(self.app, 120)
        npage = self.window.network_page
        from gatekeeper.gui.pages import block_connection_view, SCOPE_APP

        toasts = []
        self.assertTrue(
            block_connection_view(
                self.controller,
                pending_view,
                SCOPE_APP,
                lambda text, undo=None, duration=1000: toasts.append(text),
            )
        )
        _wait_until(
            self.app,
            pending_future.done,
            message="pending AskRule was not resolved by right-click block",
        )
        resolved_rule = pending_future.result(timeout=1)
        self.assertEqual(resolved_rule.action, ACTION_DENY)
        self.assertEqual(resolved_rule.duration, DURATION_ALWAYS)
        _pump(self.app, 120)
        self.assertEqual(self.controller.pending, [])

        # Inbound/system rows are read-only and explain why.
        inbound = views[0]
        messages = []
        from gatekeeper.gui.pages import block_connection_view as block_fn

        self.assertFalse(
            block_fn(
                self.controller,
                inbound,
                SCOPE_APP,
                lambda text, undo=None, duration=1000: messages.append(text),
            )
        )
        self.assertTrue(any("info only" in m.lower() for m in messages))


if __name__ == "__main__":
    unittest.main()
