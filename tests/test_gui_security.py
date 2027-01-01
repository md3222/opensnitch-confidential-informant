"""Regression tests for privacy-mask leaks, pending undo/toasts, enrichment
refresh, theme/favicon hooks and drawer cleanup."""

from __future__ import annotations

import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

from PyQt5 import QtCore, QtGui, QtWidgets
from PyQt5.QtCore import QPoint, QSettings, Qt
from PyQt5.QtGui import QColor, QPalette, QPixmap

from gatekeeper.gui import favicons, netwatch_model as nm, pages, theme, widgets
from gatekeeper.gui import netwatch_model as nm  # noqa: F401
from gatekeeper.gui.controller import PendingGroup
from gatekeeper.gui.pages import (
    ActivityPage,
    AppsPage,
    NetworkPage,
    block_connection_view,
    show_connection_context_menu,
)
from gatekeeper.gui.theme import apply_theme
from gatekeeper.gui.widgets import (
    AdvancedDialog,
    AppCard,
    AppDetailDrawer,
    AppTreeHeader,
    ConnectionRow,
    InspectorDrawer,
    NetworkDetailDrawer,
    NetworkRow,
    PendingCard,
    PendingDecisionDialog,
    ThemeTile,
    _technical_details_for_proto,
    _technical_details_for_view,
)
from gatekeeper.proto_bridge import (
    DURATION_ALWAYS,
    DURATION_ONCE,
    OPERAND_DEST_IP,
    OPERAND_PROCESS_ID,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    OPERAND_SOURCE_IP,
    OPERAND_SOURCE_PORT,
    OPERAND_USER_ID,
    ui_pb2,
)
from gatekeeper.rules import SCOPE_APP, SCOPE_ENDPOINT
from tools.mock_daemon import make_connection

from tests.test_gui import (
    _GuiTestBase,
    _make_view,
    _pump,
    _wait_until,
)


RAW_SECRETS = [
    "/home/alice",
    "secret.py",
    "/usr/bin/python3",
    "--secret-token",
    "4242",
    "alice",
    "Secret Owner",
    "Secretland",
    "140.82.112.3",
    "secret.example.invalid",
    "AS99999",
]


class _Signal:
    def __init__(self):
        self.slots = []

    def connect(self, slot):
        self.slots.append(slot)

    def emit(self, *args):
        for slot in list(self.slots):
            slot(*args)


class _FakeSignals:
    def __init__(self):
        self.snapshot_changed = _Signal()
        self.pending_changed = _Signal()
        self.pending_confirmed = _Signal()
        self.rules_changed = _Signal()
        self.mask_changed = _Signal()
        self.status_changed = _Signal()
        self.auto_state_changed = _Signal()


class _Resolver:
    def __init__(self, info=None):
        self.info = info or nm.DestinationInfo(
            host="140.82.112.3",
            category="public",
            category_label="",
            whois_state="ok",
            owner="Owner One",
            country="United States",
            country_code="US",
            asn="AS64500",
            plain="Owner One — United States",
        )
        self.lookups = 0

    def lookup(self, host):
        self.lookups += 1
        return self.info

    def describe_connection(self, connection, mask=False):
        if mask:
            return "Hidden destination"
        info = self.lookup(str(getattr(connection, "dst_ip", "") or ""))
        return info.display_plain


class _FakeController:
    def __init__(self, mask=False, resolver=None, pending_groups=None):
        self.mask = bool(mask)
        self.resolver = resolver or _Resolver()
        self.rules = []
        self.pending = []
        self.missed = []
        self.snapshot = None
        self.status = {"connected": True, "firewall_running": True, "config": ""}
        self._signals = _FakeSignals()
        self._pending_groups = list(pending_groups or [])
        self.auto = {}

    @property
    def snapshot_changed(self):
        return self._signals.snapshot_changed

    @property
    def pending_changed(self):
        return self._signals.pending_changed

    @property
    def pending_confirmed(self):
        return self._signals.pending_confirmed

    @property
    def rules_changed(self):
        return self._signals.rules_changed

    @property
    def mask_changed(self):
        return self._signals.mask_changed

    @property
    def status_changed(self):
        return self._signals.status_changed

    @property
    def auto_state_changed(self):
        return self._signals.auto_state_changed

    def pending_groups(self):
        return list(self._pending_groups)

    def permission_status(self, view):
        return ("Allowed", "allowed")

    def auto_state(self):
        return dict(self.auto)


def _script_view(**overrides):
    base = _make_view(
        key_suffix="script-view",
        app_path="/usr/bin/python3",
        app_name="Python — secret.py",
        remote_host="140.82.112.3",
        remote_port=443,
        local_port=49238,
    )
    dest = replace(
        base.destination,
        owner="Secret Owner LLC",
        country="Secretland",
        country_code="SL",
        asn="AS99999",
        ptr_state="ok",
        ptr_text="secret.example.invalid",
        plain="Secret Owner LLC — Secretland",
        category_label="secret-category",
    )
    fields = dict(base.fields)
    fields.update(
        {
            "dst_host": "secret.example.com",
            "process_path": "/usr/bin/python3",
            "process_command": "/usr/bin/python3 /home/alice/secret.py --secret-token",
        }
    )
    values = dict(
        app_description="Python script: /home/alice/secret.py",
        process_command="/usr/bin/python3 /home/alice/secret.py --secret-token",
        process_user="alice",
        process_pid=4242,
        destination=dest,
        fields=fields,
    )
    values.update(overrides)
    return replace(base, **values)


def _app_data(mask=False):
    return {
        "key": "/usr/bin/python3#Python#python:script:/home/alice/secret.py",
        "identifier": "/usr/bin/python3",
        "icon_ident": "/usr/bin/python3",
        "args": ["/usr/bin/python3", "/home/alice/secret.py"],
        "name": "Python — secret.py",
        "description": "Python script: /home/alice/secret.py",
        "rules": [],
        "live": [],
        "pending_count": 0,
        "state": "waiting",
        "mask": bool(mask),
    }


def _pending_connection():
    return make_connection(
        "/usr/bin/python3",
        "example.com",
        args=["/usr/bin/python3", "/home/alice/secret.py"],
        process_id=4242,
    )


def _pending_group(conn=None, token=1):
    conn = conn or _pending_connection()
    info = SimpleNamespace(
        token=token,
        created=time.time(),
        connection=conn,
        process_path=getattr(conn, "process_path", ""),
    )
    return PendingGroup(
        group_key=("peer", f"group-{token}"),
        entries=[info],
        tokens=[token],
        representative=info,
        count=1,
        created=info.created,
    )


def _widget_text(widget):
    parts = [widget.toolTip(), widget.accessibleName()]
    for label in widget.findChildren(QtWidgets.QLabel):
        parts.append(label.text())
        parts.append(label.toolTip())
    for button in widget.findChildren(QtWidgets.QAbstractButton):
        if hasattr(button, "accessibleName"):
            parts.append(button.accessibleName())
        parts.append(button.toolTip())
    return "\n".join(str(part or "") for part in parts)


def _assert_no_secrets(testcase, text, secrets=RAW_SECRETS):
    for secret in secrets:
        testcase.assertNotIn(secret, text)


def _solid_pixmap(color, size=28):
    pm = QPixmap(size, size)
    pm.fill(QColor(color))
    return pm


def _rule(name, duration, action="allow", operand=OPERAND_PROCESS_PATH, data="/usr/bin/python3"):
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        action=action,
        duration=duration,
        created=1,
    )
    rule.operator.type = "simple"
    rule.operator.operand = operand
    rule.operator.data = data
    return rule


class _WidgetTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        apply_theme(cls.app)


class PrivacyMaskTests(_WidgetTestCase):
    def test_technical_details_hide_paths_pid_and_descriptions(self):
        view = _script_view()
        conn = SimpleNamespace(
            process_path="/usr/bin/python3",
            process_args=["/usr/bin/python3", "/home/alice/secret.py", "--secret-token"],
            process_id=4242,
            user_id=1000,
            dst_ip="140.82.112.3",
            dst_host="secret.example.com",
            dst_port=443,
            protocol="tcp",
            src_ip="10.0.3.1",
            src_port=49238,
        )
        ctrl = _FakeController(mask=True)
        proto_details = dict(_technical_details_for_proto(conn, ctrl, True))
        view_details = dict(_technical_details_for_view(view, True))
        for details in (proto_details, view_details):
            self.assertNotIn("Process ID", details)
            self.assertEqual(details["Process path"], "Hidden details")
            self.assertEqual(details["Command"], "Hidden details")
            self.assertEqual(details["User"], "Hidden details")
            self.assertEqual(details["Remote endpoint"], "Hidden destination")
            joined = "\n".join(details.values())
            _assert_no_secrets(self, joined)
        self.assertEqual(view_details["App"], "Python")
        self.assertEqual(proto_details["App"], "Hidden app")

    def test_drawers_cards_pending_and_advanced_mask_app_identity(self):
        view = _script_view()
        ctrl = _FakeController(mask=True)

        drawer = NetworkDetailDrawer()
        drawer.set_view(view, True)
        _assert_no_secrets(self, _widget_text(drawer))

        inspector = InspectorDrawer(ctrl)
        inspector.set_connection(view)
        _assert_no_secrets(self, _widget_text(inspector))

        card = AppCard(_app_data(mask=True))
        _assert_no_secrets(self, _widget_text(card))
        self.assertIn("Python", card._name_label.full_text())

        app_drawer = AppDetailDrawer()
        app_drawer.set_app(_app_data(mask=True), True)
        _assert_no_secrets(self, _widget_text(app_drawer))

        group = _pending_group()
        pending = PendingCard(ctrl, group, mask=True)
        _assert_no_secrets(self, _widget_text(pending))
        pending_dialog = PendingDecisionDialog(ctrl, group, mask=True)
        _assert_no_secrets(self, _widget_text(pending_dialog))
        self.assertIn("Python", pending_dialog._title_label.text())

        # Unmasked UI still shows the normal descriptive identity.
        unmasked = AppCard(_app_data(mask=False))
        self.assertIn("/home/alice/secret.py", unmasked._subtitle_label.toolTip())
        self.assertIn("secret.py", unmasked._name_label.full_text())
        NetworkRow(view, mask=False).update_view(view)

        # Advanced operand table hides every identifying operand value.
        operands = [
            (OPERAND_PROCESS_PATH, "/usr/bin/python3"),
            ("process.command", "/usr/bin/python3 /home/alice/secret.py"),
            (OPERAND_PROCESS_ID, "4242"),
            (OPERAND_USER_ID, "1000"),
            (OPERAND_SOURCE_IP, "10.0.3.1"),
            (OPERAND_SOURCE_PORT, "49238"),
            ("source.network", "10.0.3.0/24"),
            (OPERAND_DEST_IP, "140.82.112.3"),
            ("dest.host", "secret.example.com"),
            ("dest.port", "443"),
            ("dest.network", "140.82.0.0/16"),
            (OPERAND_PROTOCOL, "tcp"),
        ]
        rules = [_rule(f"r{i}", DURATION_ALWAYS, operand=op, data=data) for i, (op, data) in enumerate(operands)]
        adv_ctrl = SimpleNamespace(mask=True, rules=rules, snapshot=None, status={"config": ""})
        dialog = AdvancedDialog(adv_ctrl)
        operators_text = "\n".join(dialog._rules_table.item(r, 4).text() for r in range(len(rules)))
        for secret in ("/usr/bin/python3", "/home/alice", "secret.py", "4242", "1000", "10.0.3.1", "49238", "140.82.112.3", "secret.example.com", "443"):
            self.assertNotIn(secret, operators_text)
        self.assertIn("Hidden details", operators_text)
        self.assertIn("protocol=tcp", operators_text)
        dialog.close()

    def test_masked_haystacks_and_auto_summary_hide_paths_and_descriptions(self):
        view = _script_view()
        dummy = SimpleNamespace(controller=_FakeController(mask=True))
        for fn in (ActivityPage._view_haystack, NetworkPage._view_haystack):
            masked = " ".join(str(x) for x in fn(dummy, view, True))
            unmasked = " ".join(str(x) for x in fn(dummy, view, False))
            _assert_no_secrets(self, masked)
            self.assertIn("/home/alice/secret.py", unmasked)
            self.assertIn("/usr/bin/python3", unmasked)

        group = _pending_group()
        hay = ActivityPage._pending_haystack(dummy, group)
        _assert_no_secrets(self, " ".join(str(x) for x in hay))
        dummy_unmasked = SimpleNamespace(controller=_FakeController(mask=False))
        hay_unmasked = ActivityPage._pending_haystack(dummy_unmasked, group)
        self.assertIn("/home/alice/secret.py", " ".join(str(x) for x in hay_unmasked))

        # Auto box hides script basenames under the mask.
        resolver = _Resolver()
        ctrl = _FakeController(mask=True, resolver=resolver)
        decision = SimpleNamespace(
            count=1,
            connection=SimpleNamespace(
                process_path="/usr/bin/python3",
                process_args=["/usr/bin/python3", "/home/alice/secret.py"],
                dst_host="secret.example.com",
                dst_ip="140.82.112.3",
                dst_port=443,
            ),
            reason="Loopback connection — stays on this computer",
        )
        ctrl.auto = {"decisions": [decision]}
        page = ActivityPage(ctrl, lambda *a, **k: None)
        try:
            _assert_no_secrets(self, _widget_text(page.auto_box))
            self.assertIn("Hidden destination", page.auto_label.text())
        finally:
            page._timer.stop()

        # Settings auto summary masks recent decisions and always normalizes learned labels.
        class Stub:
            def __init__(self):
                self.mask = True
                self.rules = []
                self.status = {"connected": False, "firewall_running": False}
                self.snapshot = SimpleNamespace(osn_status="x")
                self.auto_config = SimpleNamespace(
                    enabled=True, allow_loopback=True, allow_standard_processes=False, learn=True
                )

            def auto_state(self):
                return {
                    "config": self.auto_config,
                    "decisions": [decision],
                    "learned": [
                        SimpleNamespace(
                            app_label="secret.py",
                            app_path="/usr/bin/python3",
                            destination="secret.example.com",
                            port=443,
                        )
                    ],
                }

            def set_auto_config(self, **_kwargs):
                pass

        settings_page = pages.SettingsPage(Stub())
        summary = settings_page.auto_summary.text()
        _assert_no_secrets(self, summary)
        self.assertIn("Hidden destination", summary)
        self.assertIn("Python", summary)

    def test_hidden_parent_auto_box_clears_explicit_visibility(self):
        ctrl = _FakeController()
        ctrl.auto = {
            "decisions": [
                SimpleNamespace(
                    count=1,
                    connection=SimpleNamespace(
                        process_path="/usr/bin/curl",
                        process_args=["curl"],
                        dst_host="example.com",
                        dst_ip="93.184.216.34",
                        dst_port=443,
                    ),
                    reason="Loopback connection",
                )
            ]
        }
        page = ActivityPage(ctrl, lambda *a, **k: None)
        try:
            self.assertFalse(page.auto_box.isHidden())
            ctrl.auto = {"decisions": []}
            page._update_auto_box()
            self.assertTrue(page.auto_box.isHidden())
            self.assertEqual(page.auto_label.text(), "")
            self.assertEqual(page.auto_label.toolTip(), "")
        finally:
            page._timer.stop()


class AsyncMaskToastTests(_GuiTestBase):
    def setUp(self):
        super().setUp()
        self.window.controller.worker.stop()
        _pump(self.app, 60)

    def test_block_connection_async_uses_current_mask_for_toast(self):
        view = _script_view()
        toasts = []

        class FakeController:
            mask = True  # mask ON at decision time

            def pending_group_tokens_for_view(self, _view):
                return []

            def add_rule_from_connection_async(self, *_args, **kwargs):
                self.callback = kwargs["callback"]

            def delete_rule_async(self, name, callback):
                callback(SimpleNamespace(ok=True))

        ctrl = FakeController()
        self.assertTrue(
            block_connection_view(
                ctrl,
                view,
                SCOPE_ENDPOINT,
                lambda text, undo=None, duration=1000: toasts.append((text, undo)),
            )
        )
        ctrl.mask = False  # toggle OFF during async — decision-time mask should win
        ctrl.callback(SimpleNamespace(ok=True, rule=SimpleNamespace(name="r1", duration=DURATION_ALWAYS)))
        text, undo = toasts[-1]
        self.assertIn("Hidden destination", text)
        _assert_no_secrets(self, text)

    def test_apps_connection_block_async_toast_masks_after_toggle(self):
        view = _script_view()
        toasts = []
        saved = self.window.controller.add_rule_from_connection_async
        captured = {}

        def fake_add(_conn, action, duration, scope="app", callback=None):
            captured["callback"] = callback

        self.window.controller.worker.stop()
        _pump(self.app, 60)
        self.window.controller.add_rule_from_connection_async = fake_add
        try:
            page = self.window.apps_page
            check = QtWidgets.QCheckBox()
            page.toast = lambda text, undo=None, duration=1000: toasts.append((text, undo))
            self.window.controller.set_mask(True)  # mask ON at decision time
            page._on_connection_block_toggled(view, True, check)
            self.assertIn("callback", captured)
            self.window.controller.set_mask(False)  # toggle OFF during async — decision-time mask should win
            _pump(self.app, 80)
            captured["callback"](
                SimpleNamespace(
                    ok=True,
                    rule=SimpleNamespace(name="r-block", duration=DURATION_ALWAYS),
                )
            )
            _pump(self.app, 40)
        finally:
            self.window.controller.add_rule_from_connection_async = saved
            self.window.controller.set_mask(False)
            _pump(self.app, 40)
        self.assertTrue(toasts)
        text = toasts[-1][0]
        self.assertIn("Hidden destination", text)
        _assert_no_secrets(self, text)


class PendingUndoAndToastTests(_WidgetTestCase):
    def test_block_connection_pending_undo_deletes_all_persistent_rules(self):
        view = _script_view()
        toasts = []

        class FakeController:
            mask = False
            pending = []

            def __init__(self, result):
                self.result = result
                self.deleted = []

            def pending_group_tokens_for_view(self, _view):
                return [[1]]

            def resolve_pending(self, tokens, action, duration, scope="app", ignore_stale=False):
                return self.result

            def delete_rule_async(self, name, callback):
                self.deleted.append(name)
                callback(SimpleNamespace(ok=True))

        always1 = SimpleNamespace(name="block-always", duration=DURATION_ALWAYS)
        always2 = SimpleNamespace(name="block-always-2", duration=DURATION_ALWAYS)
        once = SimpleNamespace(name="block-once", duration=DURATION_ONCE)
        ctrl = FakeController(
            SimpleNamespace(ok=True, rule=always1, rules=[always1, once], resolved_tokens=2)
        )
        self.assertTrue(
            block_connection_view(
                ctrl,
                view,
                SCOPE_APP,
                lambda text, undo=None, duration=1000: toasts.append((text, undo)),
            )
        )
        text, undo = toasts[-1]
        self.assertIn("Blocked Python", text)
        self.assertIsNotNone(undo)
        undo()
        self.assertEqual(ctrl.deleted, ["block-always"])
        self.assertNotIn("block-once", ctrl.deleted)

        # Multiple persistent rules merge into one undo deleting all of them.
        ctrl2 = FakeController(
            SimpleNamespace(
                ok=True,
                rule=always1,
                rules=[always1, always2, once],
                resolved_tokens=2,
            )
        )
        toasts.clear()
        block_connection_view(
            ctrl2,
            view,
            SCOPE_APP,
            lambda text, undo=None, duration=1000: toasts.append((text, undo)),
        )
        undo2 = toasts[-1][1]
        self.assertIsNotNone(undo2)
        undo2()
        self.assertEqual(ctrl2.deleted, ["block-always", "block-always-2"])

        # Only one-time companion rule: no bogus persistent undo.
        ctrl3 = FakeController(
            SimpleNamespace(ok=True, rule=once, rules=[once], resolved_tokens=1)
        )
        toasts.clear()
        block_connection_view(
            ctrl3,
            view,
            SCOPE_APP,
            lambda text, undo=None, duration=1000: toasts.append((text, undo)),
        )
        text3, undo3 = toasts[-1]
        self.assertIsNone(undo3)
        self.assertIn("once", text3)

    def test_pending_confirmed_coalesces_companions_and_merges_undo(self):
        ctrl = _FakeController()
        toasts = []
        ctrl.delete_rule_async = lambda name, cb: (
            deleted.append(name),
            cb(SimpleNamespace(ok=True)),
        )
        deleted = []
        page = ActivityPage(ctrl, lambda text, undo=None, duration=1000: toasts.append((text, undo)))
        try:
            always1 = _rule("allow-always-1", DURATION_ALWAYS)
            companion = _rule("allow-once-companion", DURATION_ONCE)
            page._on_pending_confirmed(always1)
            page._on_pending_confirmed(companion)
            self.assertEqual(len(toasts), 1)
            text, undo = toasts[-1]
            self.assertIn("Always allowed", text)
            self.assertIsNotNone(undo)
            undo()
            self.assertEqual(deleted, ["allow-always-1"])

            # Two persistent confirmations for the same decision share one undo.
            toasts.clear()
            deleted.clear()
            always2 = _rule("allow-always-2", DURATION_ALWAYS)
            always3 = _rule("allow-always-3", DURATION_ALWAYS)
            page._on_pending_confirmed(always2)
            page._on_pending_confirmed(always3)
            self.assertEqual(len(toasts), 1)
            undo2 = toasts[-1][1]
            self.assertIsNotNone(undo2)
            undo2()
            self.assertEqual(deleted, ["allow-always-2", "allow-always-3"])

            # Block flow already showed its undo toast: confirmation is skipped.
            toasts.clear()
            block_rule = _rule("deny-block-flow", DURATION_ALWAYS, action="deny")
            ctrl.pending_group_tokens_for_view = lambda _v: [[1]]
            ctrl.resolve_pending = lambda *a, **k: SimpleNamespace(
                ok=True, rule=block_rule, rules=[block_rule], resolved_tokens=1
            )
            view = _script_view()
            block_connection_view(
                ctrl,
                view,
                SCOPE_APP,
                lambda text, undo=None, duration=1000: toasts.append((text, undo)),
            )
            self.assertEqual(len(toasts), 1)
            page._on_pending_confirmed(block_rule)
            self.assertEqual(len(toasts), 1)
        finally:
            page._timer.stop()


class EnrichmentRefreshTests(_WidgetTestCase):
    def test_inspector_signature_includes_ptr_whois_owner_changes(self):
        ctrl = _FakeController()
        view = _make_view(
            key_suffix="enrich",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            remote_host="140.82.112.3",
            destination=nm.DestinationInfo(
                host="140.82.112.3",
                category="public",
                category_label="",
                whois_state="ok",
                owner="Same Owner",
                country="Same Country",
                plain="Same Plain",
                ptr_state="pending",
                ptr_text="",
            ),
        )
        changed = replace(
            view,
            destination=replace(view.destination, ptr_state="ok", ptr_text="ptr.example.invalid"),
        )
        page = ActivityPage(ctrl, lambda *a, **k: None)
        try:
            sig1 = page._inspector_signature(view)
            sig2 = page._inspector_signature(changed)
            self.assertNotEqual(sig1, sig2)
            page._on_row_clicked(view)
            labels = "\n".join(lbl.text() for lbl in page.inspector.findChildren(QtWidgets.QLabel))
            self.assertIn("Looking up host name", labels)
            page._on_row_clicked(changed)
            labels = "\n".join(lbl.text() for lbl in page.inspector.findChildren(QtWidgets.QLabel))
            self.assertIn("ptr.example.invalid", labels)
        finally:
            page._timer.stop()

    def test_pending_card_and_dialog_refresh_enrichment_in_place(self):
        resolver = _Resolver()
        conn = make_connection("firefox", "93.184.216.34")
        info = SimpleNamespace(
            token=1,
            created=time.time(),
            connection=conn,
            process_path=getattr(conn, "process_path", ""),
        )
        group = PendingGroup(
            group_key=("peer", "enrich-pending"),
            entries=[info],
            tokens=[1],
            representative=info,
            count=1,
            created=info.created,
        )
        ctrl = _FakeController(resolver=resolver)
        ctrl._pending_groups = [group]
        page = ActivityPage(ctrl, lambda *a, **k: None)
        try:
            card = page._pending_cards[0]
            card._details_widget.setVisible(True)
            self.assertEqual(card._detail_values["Owner / location"].text(), "Owner One · United States · AS64500")
            self.assertIn("connect to Owner One — United States", card._title_label.text())

            dialog = page.open_decision_dialog()
            self.assertIn("Owner One", dialog._dest_label.text())

            new_info = nm.DestinationInfo(
                host="93.184.216.34",
                category="public",
                category_label="",
                whois_state="ok",
                owner="New Owner LLC",
                country="Newland",
                country_code="NL",
                asn="AS99999",
                plain="New Owner LLC — Newland",
            )
            resolver.info = new_info
            page._tick()
            self.assertIs(page._pending_cards[0], card)
            self.assertEqual(
                card._detail_values["Owner / location"].text(),
                "New Owner LLC · Newland · AS99999",
            )
            self.assertIn("connect to New Owner LLC — Newland", card._title_label.text())
            self.assertIs(page._decision_dialog, dialog)
            self.assertIn("New Owner LLC", dialog._dest_label.text())

            # A snapshot also refreshes an already open card without replacing it.
            newer = replace(
                new_info,
                owner="Snapshot Owner",
                plain="Snapshot Owner — Newland",
            )
            resolver.info = newer
            page._on_snapshot(
                nm.Snapshot(
                    timestamp=time.time(),
                    hostname="mx",
                    ifaces=["eth0"],
                    rx_bps=0.0,
                    tx_bps=0.0,
                    rx_total=0,
                    tx_total=0,
                    osn_status="ON",
                    connections=[],
                    last_activity=time.time(),
                    pending_lookups=0,
                )
            )
            self.assertIs(page._pending_cards[0], card)
            self.assertIn("Snapshot Owner", card._title_label.text())
        finally:
            page._timer.stop()


class ThemeFaviconHookTests(_WidgetTestCase):
    def test_theme_tile_preview_and_settings_refresh(self):
        old_palette = QPalette(self.app.palette())
        try:
            theme.apply_theme(self.app, "auto")
            tile = ThemeTile({"id": "auto", "name": "Auto", "description": "Auto", "dark": False})
            before = tile._preview_label.pixmap().cacheKey()
            dark = QPalette()
            dark.setColor(QPalette.Window, QColor("#202225"))
            dark.setColor(QPalette.WindowText, QColor("#f2f2f2"))
            dark.setColor(QPalette.Base, QColor("#181a1c"))
            dark.setColor(QPalette.Text, QColor("#f2f2f2"))
            dark.setColor(QPalette.Button, QColor("#2b2e31"))
            dark.setColor(QPalette.ButtonText, QColor("#f2f2f2"))
            self.app.setPalette(dark)
            theme.clear_preview_cache()
            tile.refresh_preview()
            after = tile._preview_label.pixmap().cacheKey()
            self.assertNotEqual(before, after)
        finally:
            self.app.setPalette(old_palette)
            theme.apply_theme(self.app, "auto")

        class Stub:
            mask = False
            rules = []
            status = {"connected": False, "firewall_running": False}
            snapshot = SimpleNamespace(osn_status="x")

        page = pages.SettingsPage(Stub())
        called = []
        for tile in page._theme_tiles.values():
            original = tile.refresh_preview
            tile.refresh_preview = lambda original=original: (
                called.append(1),
                original(),
            )[1]
        page.refresh_theme_previews()
        self.assertEqual(len(called), len(page._theme_tiles))
        self.assertTrue(callable(getattr(page, "refresh_theme_tiles", None)))
        self.assertTrue(callable(getattr(page, "_refresh_theme_previews", None)))

    def test_rows_headers_cards_and_pending_icons_refresh(self):
        view = _make_view(
            key_suffix="icon-row",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
        )
        row = ConnectionRow(view, "Allowed", "allowed", False)
        before = row._icon_label.pixmap().cacheKey()
        with mock.patch.object(
            widgets,
            "app_icon",
            side_effect=lambda *_a, **_k: QtGui.QIcon(_solid_pixmap("#336699", 30)),
        ):
            row.update_live(view)
        self.assertNotEqual(row._icon_label.pixmap().cacheKey(), before)

        header = AppTreeHeader("app:firefox", [view], {}, True, False)
        header_before = header._icon_label.pixmap().cacheKey()
        other = _make_view(
            key_suffix="icon-other",
            app_path="/usr/bin/other-tool",
            app_name="Other Tool",
        )
        with mock.patch.object(
            widgets,
            "app_icon",
            side_effect=lambda path, *_a, **_k: QtGui.QIcon(
                _solid_pixmap("#00aa00" if "other" in path else "#aa0000", 28)
            ),
        ):
            header.update_data([other], {}, True, False, title="")
        self.assertEqual(header._app_label.text(), "Other Tool")
        self.assertNotEqual(header._icon_label.pixmap().cacheKey(), header_before)

        ctrl = _FakeController()
        group = _pending_group()
        card = PendingCard(ctrl, group, mask=False)
        card_before = card._app_icon_label.pixmap().cacheKey()
        with mock.patch.object(
            favicons,
            "app_badge_pixmap",
            return_value=_solid_pixmap("#ff00ff", 34),
        ):
            card.update_group(group)
        self.assertNotEqual(card._app_icon_label.pixmap().cacheKey(), card_before)

        drawer = NetworkDetailDrawer()
        secret = _script_view()
        drawer.set_view(secret, False)
        icons_before = {
            lbl.pixmap().cacheKey()
            for lbl in drawer.findChildren(QtWidgets.QLabel)
            if lbl.pixmap() is not None and not lbl.pixmap().isNull()
        }
        with mock.patch.object(
            favicons,
            "app_badge_pixmap",
            return_value=_solid_pixmap("#123456", 36),
        ), mock.patch.object(
            favicons,
            "destination_pixmap_for_view",
            return_value=_solid_pixmap("#654321", 20),
        ):
            drawer.refresh_theme()
        icons_after = {
            lbl.pixmap().cacheKey()
            for lbl in drawer.findChildren(QtWidgets.QLabel)
            if lbl.pixmap() is not None and not lbl.pixmap().isNull()
        }
        self.assertNotEqual(icons_before, icons_after)


class MiscFixTests(_WidgetTestCase):
    def test_collapsed_pending_card_focus_policy_and_shortcuts(self):
        ctrl = _FakeController()
        group = _pending_group()
        collapsed = PendingCard(ctrl, group, collapsed=True, mask=False)
        self.assertEqual(collapsed.focusPolicy() & Qt.StrongFocus, Qt.StrongFocus)
        self.assertTrue(bool(collapsed.property("keyboardFocusable")))
        self.assertEqual(collapsed.findChildren(QtWidgets.QShortcut), [])
        expanded = PendingCard(ctrl, group, collapsed=False, mask=False)
        self.assertEqual(expanded.focusPolicy() & Qt.StrongFocus, Qt.StrongFocus)
        self.assertGreaterEqual(len(expanded.findChildren(QtWidgets.QShortcut)), 3)

    def test_drawer_close_clears_hidden_sensitive_text_and_state(self):
        view = _script_view()
        net = NetworkDetailDrawer()
        net.set_view(view, False)
        self.assertIn("Secret Owner", _widget_text(net))
        net_closed = []
        net.closed.connect(lambda: net_closed.append(1))
        net._on_close()
        self.assertEqual(net_closed, [1])
        self.assertIsNone(net.view)
        self.assertEqual(net._live_labels, {})
        _assert_no_secrets(self, _widget_text(net))

        ctrl = _FakeController()
        inspector = InspectorDrawer(ctrl)
        inspector.set_connection(view)
        insp_closed = []
        inspector.closed.connect(lambda: insp_closed.append(1))
        inspector._on_close()
        self.assertEqual(insp_closed, [1])
        self.assertIsNone(inspector.view)
        self.assertEqual(inspector._detail_values, {})
        _assert_no_secrets(self, _widget_text(inspector))

        app_drawer = AppDetailDrawer()
        app_drawer.set_app(_app_data(mask=False), False)
        app_closed = []
        app_drawer.closed.connect(lambda: app_closed.append(1))
        app_drawer._on_close()
        self.assertEqual(app_closed, [1])
        self.assertIsNone(app_drawer._current_key)
        self.assertIsNone(app_drawer._app_data)
        self.assertEqual(app_drawer._live_labels, {})
        _assert_no_secrets(self, _widget_text(app_drawer))

    def test_context_menu_unknown_owner_outbound_wording(self):
        view = _script_view()
        view = replace(
            view,
            app_path="",
            app_name="Background process",
            category="outbound",
            is_inbound=False,
            is_listening=False,
        )
        captured = []

        def fake_exec(menu, _pos):
            captured.append(menu)
            return None

        with mock.patch.object(QtWidgets.QMenu, "exec_", new=fake_exec):
            show_connection_context_menu(
                None,
                _FakeController(),
                view,
                False,
                lambda *a, **k: None,
                QPoint(5, 5),
            )
        texts = " ".join(action.text() for action in captured[-1].actions())
        self.assertIn("owned by the system", texts)
        self.assertNotIn("Incoming traffic", texts)

        inbound = replace(view, is_inbound=True, category="inbound")
        with mock.patch.object(QtWidgets.QMenu, "exec_", new=fake_exec):
            show_connection_context_menu(
                None,
                _FakeController(),
                inbound,
                False,
                lambda *a, **k: None,
                QPoint(5, 5),
            )
        in_texts = " ".join(action.text() for action in captured[-1].actions())
        self.assertIn("Incoming traffic", in_texts)

    def test_compact_chips_fit_bold_checked_labels_across_themes(self):
        original = theme.active_theme()
        labels = {"allowed": "Allowed", "blocked": "Blocked", "waiting": "Ask me"}
        try:
            for meta in theme.available_themes():
                tid = meta["id"]
                apply_theme(self.app, tid)
                data = _app_data(mask=False)
                data["state"] = "allowed"
                card = AppCard(data)
                card.show()
                _pump(self.app, 20)
                for state, _label in labels.items():
                    data = dict(data)
                    data["state"] = state
                    card.update_data(data)
                    _pump(self.app, 20)
                    for value, button in card._buttons.items():
                        self.assertEqual(button.text(), labels[value])
                        if value == state:
                            self.assertTrue(button.isChecked(), (tid, state))
                        bold_font = QtGui.QFont(button.font())
                        bold_font.setBold(True)
                        bold_advance = QtGui.QFontMetrics(bold_font).horizontalAdvance(
                            button.text()
                        )
                        # QSS horizontal padding is 8px per side; leave room for
                        # the checked bold glyphs plus border/focus changes.
                        minimum = bold_advance + 16
                        self.assertGreaterEqual(
                            button.sizeHint().width(),
                            minimum,
                            msg=f"{tid} {state} {button.text()} sizeHint",
                        )
                        self.assertGreaterEqual(
                            button.minimumSizeHint().width(),
                            minimum,
                            msg=f"{tid} {state} {button.text()} minimumSizeHint",
                        )
                        self.assertGreaterEqual(
                            button.width(),
                            minimum,
                            msg=f"{tid} {state} {button.text()} actual width",
                        )
                card.close()
        finally:
            apply_theme(self.app, original)


class _IntegrationSecurityTests(_GuiTestBase):
    def setUp(self):
        super().setUp()
        self.window.controller.worker.stop()
        _pump(self.app, 60)

    def _inject(self, views, now=None):
        now = time.time() if now is None else now
        snap = nm.Snapshot(
            timestamp=now,
            hostname="mx",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON",
            connections=list(views),
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 100)
        return snap

    def test_apps_masked_search_and_removal_closes_drawer(self):
        view = _script_view()
        self.window._select_page(1)
        _pump(self.app, 80)
        self._inject([view])
        page = self.window.apps_page
        page.set_search("secret.py")
        _pump(self.app, 80)
        self.assertGreaterEqual(len(page._apps_by_id), 1)

        self.controller.set_mask(True)
        _pump(self.app, 100)
        page.set_search("secret.py")
        _pump(self.app, 80)
        self.assertEqual(page._apps_by_id, {})
        page.set_search("/home/alice")
        _pump(self.app, 80)
        self.assertEqual(page._apps_by_id, {})
        page.set_search("Python")
        _pump(self.app, 80)
        self.assertEqual(len(page._apps_by_id), 1)
        for card in page.findChildren(QtWidgets.QFrame, "AppCard"):
            _assert_no_secrets(self, _widget_text(card))

        self.controller.set_mask(False)
        _pump(self.app, 100)
        page.set_search("secret.py")
        _pump(self.app, 80)
        self.assertEqual(len(page._apps_by_id), 1)

        # Open the app drawer, then remove the app from the snapshot.
        page.set_search("")
        _pump(self.app, 80)
        key = next(iter(page._apps_by_id))
        page._on_app_clicked(page._apps_by_id[key])
        _pump(self.app, 80)
        self.assertTrue(page.drawer.isVisible())
        closed = []
        page.drawer.closed.connect(lambda: closed.append(1))
        self._inject([])
        page._refresh_apps()
        _pump(self.app, 80)
        self.assertEqual(closed, [1])
        self.assertIsNone(page.drawer._current_key)
        self.assertIsNone(page._selected_identifier)
        _assert_no_secrets(self, _widget_text(page.drawer))

    def test_activity_and_network_removal_closes_drawer_and_hooks_exist(self):
        for name in ("activity_page", "network_page", "apps_page", "settings_page"):
            page = getattr(self.window, name)
            self.assertTrue(callable(getattr(page, "refresh_theme", None)), name)
        self.assertTrue(callable(getattr(self.window.activity_page, "refresh_favicons", None)))
        self.assertTrue(callable(getattr(self.window.network_page, "refresh_favicons", None)))
        self.assertTrue(callable(getattr(self.window.apps_page, "refresh_favicons", None)))
        self.assertTrue(callable(getattr(self.window.settings_page, "refresh_theme_previews", None)))

        view = _script_view()
        self._inject([view])
        self.window._select_page(0)
        _pump(self.app, 80)
        activity = self.window.activity_page
        row = activity._rows_by_key.get(view.key)
        if row is None:
            self.fail("activity row missing")
        closed = []
        activity.inspector.closed.connect(lambda: closed.append(1))
        activity._on_row_clicked(view)
        _pump(self.app, 80)
        self.assertTrue(activity.inspector.isVisible())
        self._inject([])
        _pump(self.app, 80)
        self.assertEqual(closed, [1])
        self.assertIsNone(activity.inspector.view)
        self.assertIsNone(activity._selected_key)
        _assert_no_secrets(self, _widget_text(activity.inspector))

        self.window._select_page(4)
        _pump(self.app, 80)
        network = self.window.network_page
        self._inject([view])
        _pump(self.app, 80)
        net_closed = []
        network.detail.closed.connect(lambda: net_closed.append(1))
        network._on_row_clicked(view.key)
        _pump(self.app, 80)
        self.assertTrue(network.detail.isVisible())
        self._inject([])
        _pump(self.app, 80)
        self.assertEqual(net_closed, [1])
        self.assertIsNone(network.detail.view)
        self.assertIsNone(network._selected_key)
        _assert_no_secrets(self, _widget_text(network.detail))

        # Theme/favicon hooks force a real rebuild of rows/cards.
        self.window._select_page(0)
        _pump(self.app, 80)
        self._inject([view])
        _pump(self.app, 80)
        old_row = activity._rows_by_key.get(view.key)
        self.assertIsNotNone(old_row)
        with mock.patch.object(
            widgets,
            "app_icon",
            side_effect=lambda *_a, **_k: QtGui.QIcon(_solid_pixmap("#336699", 30)),
        ):
            activity.refresh_theme()
            _pump(self.app, 80)
        new_row = activity._rows_by_key.get(view.key)
        self.assertIsNotNone(new_row)
        self.assertIsNot(new_row, old_row)

    def test_network_page_hidden_mask_toggle_refreshes_open_detail(self):
        view = _script_view()
        self.window._select_page(4)
        _pump(self.app, 80)
        self._inject([view])
        page = self.window.network_page
        page._on_row_clicked(view.key)
        _pump(self.app, 80)
        self.assertIn("Secret Owner", _widget_text(page.detail))
        self.window._select_page(0)
        _pump(self.app, 80)
        self.controller.set_mask(True)
        _pump(self.app, 100)
        _assert_no_secrets(self, _widget_text(page.detail))
        _assert_no_secrets(self, _widget_text(page))
        self.controller.set_mask(False)
        _pump(self.app, 80)


if __name__ == "__main__":
    unittest.main()
