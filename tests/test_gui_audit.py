"""Regression tests for the UI audit fixes (masking, Network/Activity,
Permissions/Apps/Settings, keyboard accessibility)."""

from __future__ import annotations

import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

from PyQt5 import QtCore, QtGui, QtWidgets
from PyQt5.QtCore import QPoint, Qt

from gatekeeper.gui import favicons, netwatch_model as nm, pages, widgets
from gatekeeper.gui.controller import PendingGroup
from gatekeeper.gui.pages import (
    block_connection_view,
    show_connection_context_menu,
)
from gatekeeper.gui.widgets import (
    AppCard,
    AppDetailDrawer,
    AppTreeHeader,
    ConnectionRow,
    InspectorDrawer,
    NetworkDetailDrawer,
    NetworkRow,
    PendingBanner,
    PendingCard,
    PendingDecisionDialog,
    PermissionRow,
    ProtectionBanner,
    ThemeTile,
    ToastBar,
    TreeSectionHeader,
    _technical_details_for_proto,
    _technical_details_for_view,
)
from gatekeeper.rules import (
    SCOPE_APP,
    SCOPE_ENDPOINT,
    is_remote_access_identifier,
)
from gatekeeper.services import SERVICE_BY_KEY, build_service_block_rule
from gatekeeper.proto_bridge import DURATION_ALWAYS, DURATION_ONCE, DURATION_UNTIL_RESTART
from tools.mock_daemon import make_connection

from tests.test_gui import (
    _GuiTestBase,
    _make_view,
    _pump,
    _wait_until,
)


def _key_event(key, modifiers=Qt.NoModifier):
    return QtGui.QKeyEvent(QtCore.QEvent.KeyPress, key, modifiers)


def _secret_view(**overrides):
    values = dict(
        key_suffix="audit-secret",
        app_path="/opt/firefox/firefox-bin",
        app_name="Firefox",
        remote_host="140.82.112.3",
        remote_port=443,
        local_port=49238,
        proto="tcp",
        state="ESTAB",
    )
    values.update(overrides)
    view = _make_view(**values)
    dest = replace(
        view.destination,
        owner="Secret Owner LLC",
        country="Secretland",
        country_code="SL",
        asn="AS99999",
        ptr_text="secret.example.invalid",
        ptr_state="ok",
        plain="Secret Owner LLC — Secretland",
        category_label="secret-category",
    )
    view = replace(
        view,
        destination=dest,
        process_user="secretuser",
        process_command=f"{view.app_path} --secret-token",
        service_label="SecretService",
        service_purpose="secret purpose text",
    )
    return view


class MaskPrivacyAuditTests(_GuiTestBase):
    def test_network_row_tooltips_detail_user_and_masked_search(self):
        view = _secret_view()
        row = NetworkRow(view, mask=True)
        self.assertEqual(row._name_label.toolTip(), "Firefox")
        self.assertNotIn("/opt/firefox", row._name_label.toolTip())
        self.assertNotIn("--secret-token", row._name_label.toolTip())
        self.assertEqual(row._local_label.toolTip(), "Hidden destination")
        self.assertEqual(row._remote_label.toolTip(), "Hidden destination")
        for label in row.findChildren(QtWidgets.QLabel):
            self.assertNotIn("140.82.112.3", label.toolTip())
            self.assertNotIn("10.0.3.1", label.toolTip())
            self.assertNotIn("secretuser", label.toolTip())
            self.assertNotIn("Secret Owner", label.toolTip())
            self.assertNotIn("--secret-token", label.toolTip())
        self.assertEqual(row._service_label.toolTip(), "Hidden details")

        # Detail drawer masks User and all destination details.
        drawer = NetworkDetailDrawer()
        drawer.set_view(view, True)
        joined = "\n".join(
            lbl.text() for lbl in drawer.findChildren(QtWidgets.QLabel)
        )
        self.assertIn("Hidden details", joined)
        self.assertNotIn("secretuser", joined)
        self.assertNotIn("Secret Owner", joined)
        self.assertNotIn("140.82.112.3", joined)
        self.assertNotIn("--secret-token", joined)

        # Activity inspector masks the User field and command.
        self.controller.set_mask(True)
        inspector = InspectorDrawer(self.controller)
        inspector.set_connection(view)
        joined = "\n".join(
            lbl.text() for lbl in inspector.findChildren(QtWidgets.QLabel)
        )
        self.assertIn("Hidden details", joined)
        self.assertNotIn("secretuser", joined)
        self.assertNotIn("--secret-token", joined)
        details = dict(_technical_details_for_view(view, True))
        self.assertEqual(details["User"], "Hidden details")
        self.assertEqual(details["Command"], "Hidden details")

        proto_details = dict(
            _technical_details_for_proto(
                SimpleNamespace(
                    process_path="/opt/firefox/firefox-bin",
                    process_args=["/opt/firefox/firefox-bin", "--secret-token"],
                    process_id=4242,
                    user_id=1000,
                    dst_ip="140.82.112.3",
                    dst_host="example.com",
                    dst_port=443,
                    protocol="tcp",
                    src_ip="10.0.3.1",
                    src_port=49238,
                ),
                self.controller,
                True,
            )
        )
        self.assertEqual(proto_details["User"], "Hidden details")
        self.assertEqual(proto_details["Command"], "Hidden details")
        self.assertEqual(proto_details["Remote endpoint"], "Hidden destination")

        # Network search must not use service_label/process_user while masked.
        npage = self.window.network_page
        self.assertNotIn(
            "SecretService", npage._view_haystack(view, True)
        )
        self.assertNotIn("secretuser", npage._view_haystack(view, True))
        self.assertIn("SecretService", npage._view_haystack(view, False))
        self.assertIn("secretuser", npage._view_haystack(view, False))

        apage = self.window.activity_page
        self.assertNotIn("SecretService", apage._view_haystack(view, True))
        self.assertNotIn("secret purpose", apage._view_haystack(view, True))
        self.assertNotIn("secretuser", apage._view_haystack(view, True))
        self.assertIn("SecretService", apage._view_haystack(view, False))

    def test_pending_dialog_masks_update_warning_duration_and_shortcuts(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 80)
        fut = daemon.send_askrule(
            make_connection("/usr/bin/teamviewer", "example.com")
        )
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        _pump(self.app, 80)
        page = self.window.activity_page
        dialog = page.open_decision_dialog()
        _pump(self.app, 80)
        self.assertIsNotNone(dialog)
        self.assertFalse(dialog._remote_badge.isHidden())
        self.assertIn("example.com", dialog._dest_label.text())
        self.assertGreaterEqual(dialog._block_duration_combo.count(), 2)
        sequences = {
            shortcut.key().toString()
            for shortcut in dialog.findChildren(QtWidgets.QShortcut)
        }
        self.assertTrue({"A", "Shift+A", "B"} <= sequences)

        # Mask toggled while the dialog is open updates its visible text.
        self.controller.set_mask(True)
        _pump(self.app, 100)
        self.assertTrue(dialog.isVisible())
        self.assertEqual(dialog._dest_label.text(), "To: Hidden destination")
        self.assertEqual(dialog._service_label.text(), "Hidden details")
        self.assertNotIn("example.com", dialog._dest_label.text())
        self.controller.set_mask(False)
        _pump(self.app, 100)
        self.assertIn("example.com", dialog._dest_label.text())

        # Block duration chooser is honoured by the dialog.
        emitted = []
        dialog.decided.connect(lambda *args: emitted.append(args))
        dialog._block_duration_combo.setCurrentIndex(1)
        dialog._block.click()
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0][1], "deny")
        self.assertEqual(emitted[0][2], DURATION_UNTIL_RESTART)
        dialog.reset_busy()
        # Resolve the live request so the test tears down cleanly.
        if not fut.done():
            tokens = self.controller.pending_groups()[0].tokens
            self.assertTrue(
                self.controller.resolve_pending(
                    tokens, "deny", DURATION_ONCE
                ).ok
            )
        _wait_until(self.app, fut.done)
        fut.result(timeout=1)

    def test_dialog_and_card_scope_chooser_requires_dst_ip_and_card_refreshes(self):
        no_ip_conn = make_connection(
            "/opt/firefox/firefox-bin",
            "example.com",
        )
        no_ip_conn.dst_ip = ""
        self.assertEqual(no_ip_conn.dst_ip, "")
        no_ip_conn.dst_port = 443
        info = SimpleNamespace(token=7, created=time.time(), connection=no_ip_conn)
        group = PendingGroup(
            group_key=("peer", "no-ip"),
            entries=[info],
            tokens=[7],
            representative=info,
            count=1,
            created=info.created,
        )
        dialog = PendingDecisionDialog(self.controller, group, mask=False)
        labels = [dialog._scope_combo.itemData(i) for i in range(dialog._scope_combo.count())]
        self.assertNotIn(SCOPE_ENDPOINT, labels)
        from gatekeeper.gui import widgets as widgets_mod

        card = PendingCard(self.controller, group, mask=False)
        card_scopes = [
            card._scope_combo.itemData(i) for i in range(card._scope_combo.count())
        ]
        self.assertNotIn(SCOPE_ENDPOINT, card_scopes)

        # set_group refreshes waiting time and representative text.
        new_created = info.created - 120
        other_conn = make_connection(
            "/opt/firefox/firefox-bin", "example.org"
        )
        info2 = SimpleNamespace(token=9, created=new_created, connection=other_conn)
        group2 = PendingGroup(
            group_key=group.group_key,
            entries=[info2],
            tokens=[9],
            representative=info2,
            count=1,
            created=new_created,
        )
        old_waiting = dialog._waiting_label.text()
        dialog.set_group(group2)
        self.assertNotEqual(dialog._waiting_label.text(), old_waiting)
        self.assertEqual(list(dialog.group.tokens), [9])
        self.assertIn("example.org", dialog._dest_label.text())
        self.assertNotIn("example.com", dialog._dest_label.text())
        card.update_group(group2)
        self.assertEqual(card.group.count, 1)
        dialog.set_mask(True)
        self.assertEqual(dialog._dest_label.text(), "To: Hidden destination")
        self.assertEqual(dialog._service_label.text(), "Hidden details")
        dialog.set_mask(False)
        self.assertIn("example.org", dialog._dest_label.text())

    def test_pending_card_rebuilds_when_representative_or_enrichment_changes(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 60)
        fut1 = daemon.send_askrule(make_connection("firefox", "example.com"))
        fut2 = daemon.send_askrule(make_connection("firefox", "example.com"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 2)
        _pump(self.app, 140)
        page = self.window.activity_page
        card1 = page._pending_cards[0]
        self.assertEqual(card1.group.count, 2)

        fut1.cancel()
        _wait_until(
            self.app,
            lambda: len(self.controller.pending_groups()) == 1
            and self.controller.pending_groups()[0].count == 1,
        )
        _pump(self.app, 140)
        card2 = page._pending_cards[0]
        self.assertIsNot(card2, card1)
        self.assertEqual(card2.group.count, 1)

        enriched = nm.DestinationInfo(
            host="93.184.216.34",
            category="public",
            category_label="",
            whois_state="ok",
            owner="New Enrichment Owner",
            country="United States",
            plain="New Enrichment Owner — United States",
        )
        with mock.patch.object(
            self.controller.resolver, "lookup", return_value=enriched
        ):
            page._rebuild_pending()
            _pump(self.app, 80)
            card3 = page._pending_cards[0]
            self.assertIsNot(card3, card2)
            texts = "\n".join(
                lbl.text() for lbl in card3.findChildren(QtWidgets.QLabel)
            )
            self.assertIn("New Enrichment Owner", texts)

        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(
                tokens, "deny", DURATION_ONCE
            ).ok
        )
        _wait_until(self.app, lambda: fut2.done())
        fut2.result(timeout=1)

    def test_toast_bar_clear_hides_sensitive_text(self):
        toast = ToastBar()
        called = []
        toast.show_message("Blocked Secret Owner at 140.82.112.3", lambda: called.append(1), 5000)
        self.assertTrue(toast.label.text())
        toast.hide()
        self.assertEqual(toast.label.text(), "")
        self.assertFalse(toast.isVisible())
        self.assertEqual(called, [])
        toast.show_message("temporary", None, 5000)
        toast.sanitize()
        self.assertEqual(toast.label.text(), "")
        self.assertFalse(toast.isVisible())


class NetworkAuditTests(_GuiTestBase):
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
            rx_bps=1000.0,
            tx_bps=500.0,
            rx_total=10000,
            tx_total=5000,
            osn_status="ON (daemon+UI)",
            connections=list(views),
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        _pump(self.app, 120)
        return snap

    @staticmethod
    def _net_view(suffix, *, category="outbound", **overrides):
        values = dict(
            key_suffix=f"audit-net-{suffix}",
            app_path="/opt/firefox/firefox-bin",
            app_name="Firefox",
            remote_host="140.82.112.3",
            remote_port=443,
            local_port=49238,
            now=time.time(),
        )
        values.update(overrides)
        base = _make_view(**values)
        fields = {
            "protocol": base.proto,
            "src_ip": base.local_host,
            "src_port": base.local_port,
            "dst_ip": base.remote_host,
            "dst_host": "",
            "dst_port": base.remote_port,
            "user_id": 1000,
            "process_id": base.process_pid,
            "process_path": base.app_path,
            "process_command": base.process_command,
        }
        return replace(
            base,
            key=(
                base.proto,
                base.state,
                base.local_host,
                str(base.local_port),
                base.remote_host,
                str(base.remote_port),
                f"audit-net-{suffix}",
            ),
            category=category,
            fields=fields,
        )

    def _open_network(self):
        self.window._select_page(4)
        _pump(self.app, 100)
        return self.window.network_page

    def test_filter_clears_selection_detail_and_notes_follow_visible_rows(self):
        outbound = self._net_view("out", category="outbound", service_label="HTTPS", service_purpose="")
        inbound = self._net_view(
            "in",
            category="inbound",
            remote_host="10.0.0.5",
            remote_port=33445,
            local_port=49300,
            app_path="/usr/bin/sshd",
            app_name="SSH",
            service_label="SSH",
            service_purpose="remote shell",
            inbound=True,
            direction="Receiving",
        )
        self._inject([outbound, inbound])
        npage = self._open_network()
        npage._on_row_clicked(outbound.key)
        _pump(self.app, 100)
        self.assertTrue(npage.detail.isVisible())
        self.assertEqual(npage._selected_key, outbound.key)

        npage._filter_buttons["inbound"].click()
        _pump(self.app, 100)
        self.assertIsNone(npage._selected_key)
        self.assertFalse(npage.detail.isVisible())
        notes = npage._service_notes_label.text()
        self.assertIn("SSH", notes)
        self.assertNotIn("HTTPS", notes)

        # Prefer a non-empty purpose even if the first view has none, and skip
        # empty service labels rather than inserting "Connection".
        second = self._net_view(
            "second",
            category="inbound",
            remote_host="10.0.0.6",
            remote_port=33446,
            local_port=49301,
            app_path="/usr/bin/sshd",
            app_name="SSH",
            service_label="SSH",
            service_purpose="remote shell",
            inbound=True,
            direction="Receiving",
        )
        empty_label = self._net_view(
            "empty-label",
            category="inbound",
            remote_host="10.0.0.7",
            remote_port=33447,
            local_port=49302,
            app_path="/usr/bin/sshd",
            app_name="SSH",
            service_label="",
            service_purpose="ignored purpose",
            inbound=True,
            direction="Receiving",
        )
        self._inject([second, empty_label])
        _pump(self.app, 100)
        notes = npage._service_notes_label.text()
        self.assertIn("SSH: remote shell", notes)
        self.assertNotIn("Connection:", notes)
        self.assertEqual(notes.count("SSH:"), 1)

    def test_section_move_and_tcp_state_transition_preserve_selection_and_rows(self):
        view = self._net_view("move")
        self._inject([view])
        npage = self._open_network()
        npage._on_row_clicked(view.key)
        _pump(self.app, 100)
        row = npage._rows[view.key]
        self.assertEqual(npage._detail_sig is not None, True)

        moved = replace(view, category="other")
        self._inject([moved])
        npage = self.window.network_page
        self.assertIs(npage._rows.get(view.key), row)
        self.assertEqual(npage._row_section.get(view.key), "other")
        self.assertGreaterEqual(npage._section_rows_layouts["other"].indexOf(row), 0)
        self.assertTrue(row.isVisibleTo(npage))
        self.assertEqual(npage._selected_key, view.key)

        # TCP state transition changes the key but keeps the selected socket.
        new_key = ("tcp", "FIN_WAIT", view.local_host, str(view.local_port), view.remote_host, str(view.remote_port), "audit-net-move")
        transitioned = replace(view, key=new_key, state="FIN_WAIT")
        self._inject([transitioned])
        npage = self.window.network_page
        self.assertEqual(npage._selected_key, new_key)
        self.assertIsNotNone(npage.detail.view)
        self.assertEqual(npage.detail.view.key, new_key)
        self.assertTrue(npage.detail.isVisible())
        self.assertNotIn(view.key, npage._rows)
        self.assertIn(new_key, npage._rows)
        self.assertTrue(bool(npage._rows[new_key].property("selected")))

    def test_responsive_1024_detail_open_and_process_header_alignment(self):
        view = self._net_view("responsive")
        self._inject([view])
        npage = self._open_network()
        row = npage._rows[view.key]
        header = npage._column_labels["process"]
        header_x = (
            header.mapToGlobal(QPoint(0, 0)).x()
            + header.contentsMargins().left()
        )
        name_x = row._name_label.mapToGlobal(QPoint(0, 0)).x()
        self.assertLessEqual(abs(header_x - name_x), 2, (header_x, name_x))

        npage._on_row_clicked(view.key)
        self.window.resize(1024, 720)
        _pump(self.app, 160)
        self.assertTrue(npage._responsive_compact)
        self.assertTrue(npage._column_labels["owner"].isHidden())
        self.assertTrue(npage._column_labels["state"].isHidden())
        row = npage._rows[view.key]
        self.assertTrue(row._owner_label.isHidden())
        self.assertTrue(row._state_label.isHidden())
        self.assertLessEqual(npage.detail.width(), 330)
        self.assertGreaterEqual(npage.detail.minimumWidth(), 290)
        for label in (row._name_label, row._local_label, row._remote_label, row._service_label):
            self.assertGreater(label.width(), 35)

        self.window.resize(1200, 720)
        _pump(self.app, 160)
        self.assertFalse(npage._responsive_compact)
        self.assertFalse(npage._column_labels["owner"].isHidden())
        self.assertFalse(npage._column_labels["state"].isHidden())
        self.assertFalse(row._owner_label.isHidden())
        self.assertFalse(row._state_label.isHidden())

    def test_network_hidden_page_skips_work_and_icon_cache(self):
        view = self._net_view("hidden")
        self.window._select_page(0)
        _pump(self.app, 80)
        npage = self.window.network_page
        npage._dirty = False
        with mock.patch.object(npage, "_update_view", wraps=npage._update_view) as spy:
            self._inject([view])
            self.assertFalse(spy.called)
            self.assertTrue(npage._dirty)
            self.window._select_page(4)
            _pump(self.app, 120)
            self.assertTrue(spy.called)
            self.assertIn(view.key, npage._rows)

        widgets._APP_ICON_PIXMAP_CACHE.clear()
        try:
            with mock.patch.object(widgets, "app_icon", wraps=widgets.app_icon) as icon_call:
                row1 = NetworkRow(view, mask=False)
                row1.update_view(view)
                row1.update_view(view)
                self.assertEqual(icon_call.call_count, 1)
                NetworkRow(view, mask=False)
                self.assertEqual(icon_call.call_count, 1)
        finally:
            widgets._APP_ICON_PIXMAP_CACHE.clear()

    def test_context_menu_labels_tooltips_and_deletion(self):
        from PyQt5 import sip

        view = self._net_view("ctx", destination=None)
        view = _secret_view(key_suffix="ctx-secret")
        # Use a ConnectionView-compatible outbound view with known endpoint.
        view = replace(view, remote_host="140.82.112.3", remote_port=443)
        captured = []

        def fake_exec(menu, _pos):
            captured.append(menu)
            return None

        with mock.patch.object(QtWidgets.QMenu, "exec_", new=fake_exec):
            show_connection_context_menu(
                None,
                self.controller,
                view,
                False,
                lambda *args, **kwargs: None,
                QPoint(10, 10),
            )
        menu = captured[-1]
        self.assertTrue(menu.toolTipsVisible())
        action_texts = [action.text() for action in menu.actions()]
        self.assertTrue(
            any("140.82.112.3:443" in text and "Secret Owner" not in text for text in action_texts),
            action_texts,
        )
        QtCore.QCoreApplication.sendPostedEvents(None, QtCore.QEvent.DeferredDelete)
        self.assertTrue(sip.isdeleted(menu))

        captured.clear()
        with mock.patch.object(QtWidgets.QMenu, "exec_", new=fake_exec):
            show_connection_context_menu(
                None,
                self.controller,
                view,
                True,
                lambda *args, **kwargs: None,
                QPoint(10, 10),
            )
        masked_texts = [action.text() for action in captured[-1].actions()]
        self.assertTrue(any("Hidden destination" in text for text in masked_texts), masked_texts)
        self.assertFalse(any("140.82.112.3" in text for text in masked_texts))
        self.assertFalse(any("Secret Owner" in text for text in masked_texts))

        # No destination action when there is no destination address.
        wildcard = replace(view, remote_host="0.0.0.0", remote_port=0)
        captured.clear()
        with mock.patch.object(QtWidgets.QMenu, "exec_", new=fake_exec):
            show_connection_context_menu(
                None,
                self.controller,
                wildcard,
                False,
                lambda *args, **kwargs: None,
                QPoint(10, 10),
            )
        self.assertFalse(any("→" in action.text() for action in captured[-1].actions()))

    def test_block_connection_pending_validation_and_all_stale(self):
        view = self._net_view("blockpending")
        view = replace(view, remote_host="140.82.112.3", remote_port=443)
        toasts = []

        def toast(text, undo=None, duration=1000):
            toasts.append((text, undo))

        class FakeController:
            mask = False

            def __init__(self, pending, result):
                self.pending = pending
                self.result = result
                self.resolve_calls = []
                self.deleted = []

            def pending_group_tokens_for_view(self, _view):
                return [[1], [2]]

            def resolve_pending(self, tokens, action, duration, scope="app", ignore_stale=False):
                self.resolve_calls.append(([1], action, duration, scope))
                return SimpleNamespace(ok=True, rule=SimpleNamespace(name="r1"), resolved_tokens=1)

            def resolve_pending_groups(self, groups, action, duration, scope="app", ignore_stale=False):
                self.resolve_calls.append((groups, action, duration, scope))
                return self.result

            def delete_rule_async(self, name, callback):
                self.deleted.append(name)
                callback(SimpleNamespace(ok=True))

        conn_with_ip = SimpleNamespace(dst_ip="140.82.112.3")
        conn_no_ip = SimpleNamespace(dst_ip="")
        pending_mixed = [
            SimpleNamespace(token=1, connection=conn_with_ip),
            SimpleNamespace(token=2, connection=conn_no_ip),
        ]
        ctrl = FakeController(pending_mixed, SimpleNamespace(ok=True, rule=None, resolved_tokens=0))
        changed = []
        self.assertFalse(
            block_connection_view(
                ctrl, view, SCOPE_ENDPOINT, toast, on_changed=lambda: changed.append(1)
            )
        )
        self.assertEqual(ctrl.resolve_calls, [])
        self.assertTrue(any("no destination address" in text for text, _ in toasts))

        # Endpoint scope with no dst_ip on the live view is refused too.
        no_ip_view = replace(view, remote_host="0.0.0.0", remote_port=0)
        ctrl2 = FakeController([], SimpleNamespace(ok=True, rule=None, resolved_tokens=0))
        self.assertFalse(
            block_connection_view(ctrl2, no_ip_view, SCOPE_ENDPOINT, toast)
        )
        self.assertEqual(ctrl2.resolve_calls, [])

        # All-stale multi-group resolution: opaque success with no rule/tokens.
        ctrl3 = FakeController(
            [
                SimpleNamespace(token=1, connection=conn_with_ip),
                SimpleNamespace(token=2, connection=conn_with_ip),
            ],
            SimpleNamespace(ok=True, rule=None, resolved_tokens=0),
        )
        self.assertTrue(
            block_connection_view(
                ctrl3, view, SCOPE_ENDPOINT, toast, on_changed=lambda: changed.append(1)
            )
        )
        self.assertTrue(any("already decided or cancelled" in text for text, _ in toasts))
        self.assertEqual(ctrl3.resolve_calls[0][3], SCOPE_ENDPOINT)
        self.assertEqual(changed, [1])

        # Successful pending block shows a toast with working undo.
        ctrl4 = FakeController(
            [
                SimpleNamespace(token=1, connection=conn_with_ip),
                SimpleNamespace(token=2, connection=conn_with_ip),
            ],
            SimpleNamespace(
                ok=True,
                rule=SimpleNamespace(name="block-pending"),
                resolved_tokens=2,
            ),
        )
        self.assertTrue(block_connection_view(ctrl4, view, SCOPE_ENDPOINT, toast))
        text, undo = toasts[-1]
        self.assertIn("Blocked Firefox", text)
        self.assertIn("140.82.112.3:443", text)
        self.assertIsNotNone(undo)
        undo()
        self.assertEqual(ctrl4.deleted, ["block-pending"])

    def test_activity_selection_in_place_and_header_prefers_outbound(self):
        inbound = self._net_view(
            "hdr-in",
            category="inbound",
            inbound=True,
            direction="Receiving",
            remote_host="10.0.0.9",
            remote_port=22,
            local_port=22,
            app_path="/usr/bin/sshd",
            app_name="SSH",
        )
        outbound = self._net_view(
            "hdr-out",
            app_path="/usr/bin/sshd",
            app_name="SSH",
            local_port=40000,
            remote_host="140.82.112.3",
            remote_port=443,
        )
        header = AppTreeHeader(
            "app:test", [inbound, outbound], {}, True, False
        )
        picked = []
        header.context_requested.connect(lambda view, pos: picked.append(view))
        fake_event = SimpleNamespace(
            globalPos=lambda: QPoint(1, 1), accept=lambda: None
        )
        header.contextMenuEvent(fake_event)
        self.assertIs(picked[-1], outbound)

        # Activity row selection updates in place without rebuilding the tree.
        self.window._select_page(0)
        _pump(self.app, 80)
        self._inject([outbound])
        page = self.window.activity_page
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        with mock.patch.object(page, "_rebuild_connections", wraps=page._rebuild_connections) as rebuild:
            row.clicked.emit(row.view)
            _pump(self.app, 100)
            self.assertFalse(rebuild.called)
        self.assertTrue(bool(row.property("selected")))
        self.assertTrue(page.inspector.isVisible())
        self.assertEqual(page.inspector.view.key, outbound.key)

        new_key = ("tcp", "CLOSE_WAIT", outbound.local_host, str(outbound.local_port), outbound.remote_host, str(outbound.remote_port), "audit-net-hdr-out")
        transitioned = replace(outbound, key=new_key, state="CLOSE_WAIT")
        self._inject([transitioned])
        page = self.window.activity_page
        self.assertEqual(page._selected_key, new_key)
        self.assertEqual(page.inspector.view.key, new_key)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        self.assertTrue(bool(rows[0].property("selected")))

    def test_activity_waiting_count_matches_live_rows_and_masked_row_tooltips(self):
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 80)
        fut = daemon.send_askrule(make_connection("firefox", "93.184.216.34"))
        _wait_until(self.app, lambda: len(self.controller.pending) == 1)
        view = _make_view(
            key_suffix="audit-waiting",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="93.184.216.34",
            local_port=52300,
            service_label="HTTPS",
            service_purpose="secret service purpose",
        )
        self._inject([view])
        page = self.window.activity_page
        self.assertIn("Waiting for you (1)", page._filter_buttons["waiting"].text())
        page._filter_buttons["waiting"].click()
        _pump(self.app, 100)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)

        self.controller.set_mask(True)
        _pump(self.app, 120)
        rows = page.conn_holder.findChildren(QtWidgets.QFrame, "ConnectionRow")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row._bottom_label.full_text(), "Hidden destination  ·  Hidden details")
        for label in row.findChildren(QtWidgets.QLabel):
            self.assertNotIn("93.184.216.34", label.toolTip())
            self.assertNotIn("secret service purpose", label.toolTip())
            self.assertNotIn("Example Corp", label.toolTip())
        self.controller.set_mask(False)
        _pump(self.app, 100)
        tokens = self.controller.pending_groups()[0].tokens
        self.assertTrue(
            self.controller.resolve_pending(tokens, "deny", DURATION_ONCE).ok
        )
        _wait_until(self.app, fut.done)
        fut.result(timeout=1)


class PermissionsAppsSettingsAuditTests(_GuiTestBase):
    def test_permissions_failure_force_rebuild_and_sig_commit(self):
        from gatekeeper.gui import pages as pages_mod

        class Signals(QtCore.QObject):
            rules_changed = QtCore.pyqtSignal(object)
            mask_changed = QtCore.pyqtSignal(bool)

        class FakeController:
            def __init__(self, rule):
                self.signals = Signals()
                self.rules = [rule]
                self.mask = False
                self.toggle_calls = []
                self.delete_calls = []

            @property
            def rules_changed(self):
                return self.signals.rules_changed

            @property
            def mask_changed(self):
                return self.signals.mask_changed

            def toggle_rule_async(self, rule, enabled, callback):
                self.toggle_calls.append(enabled)
                callback(SimpleNamespace(ok=False, error="simulated failure"))

            def delete_rule_async(self, rule, callback):
                self.delete_calls.append(rule)
                callback(SimpleNamespace(ok=False, error="simulated failure"))

            def restore_rule_async(self, rule, callback):
                callback(SimpleNamespace(ok=True))

        rule = build_service_block_rule(SERVICE_BY_KEY["google"])
        ctrl = FakeController(rule)
        toast_calls = []
        page = pages_mod.PermissionsPage(
            ctrl, lambda text, undo=None, duration=1000: toast_calls.append(text)
        )
        rows = page.findChildren(QtWidgets.QFrame, "PermissionRow")
        self.assertEqual(len(rows), 1)
        rows[0].toggle_box.click()
        _pump(self.app, 80)
        rows = page.findChildren(QtWidgets.QFrame, "PermissionRow")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].toggle_box.isEnabled())
        self.assertTrue(any("simulated failure" in text for text in toast_calls))

        remove = next(
            b for b in rows[0].findChildren(QtWidgets.QPushButton) if b.text() == "Remove"
        )
        remove.click()
        _pump(self.app, 80)
        rows = page.findChildren(QtWidgets.QFrame, "PermissionRow")
        remove = next(
            b for b in rows[0].findChildren(QtWidgets.QPushButton) if b.text() == "Remove"
        )
        self.assertTrue(remove.isEnabled())

        # A failed render must not commit _last_render_sig; finally re-enables.
        holder = page.list_layout.parentWidget()
        before_sig = page._last_render_sig
        ctrl.rules = [rule, build_service_block_rule(SERVICE_BY_KEY["microsoft"])]
        real_row = pages_mod.PermissionRow
        with mock.patch.object(
            pages_mod, "PermissionRow", side_effect=RuntimeError("render failed")
        ):
            with self.assertRaises(RuntimeError):
                page._rebuild()
        self.assertEqual(page._last_render_sig, before_sig)
        self.assertTrue(holder.updatesEnabled())
        page._rebuild()
        self.assertNotEqual(page._last_render_sig, before_sig)

    def test_apps_cards_fit_1200_1024_with_drawer_and_close_resets_key(self):
        self.window.controller.worker.stop()
        _pump(self.app, 60)
        now = time.time()
        views = [
            _make_view(
                key_suffix=f"apps-audit-{i}",
                app_path=f"/usr/bin/auditapp{i}",
                app_name=f"Audit Application Number {i}",
                remote_host=f"93.184.216.{10 + i}",
                local_port=54000 + i,
                now=now,
            )
            for i in range(3)
        ]
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON",
            connections=views,
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        self.window._select_page(1)
        _pump(self.app, 140)
        page = self.window.apps_page
        cards = page.findChildren(QtWidgets.QFrame, "AppCard")
        self.assertGreaterEqual(len(cards), 3)
        cards[0].clicked.emit(cards[0].app_data)
        _pump(self.app, 140)
        self.assertTrue(page.drawer.isVisible())

        for width in (1200, 1024):
            self.window.resize(width, 720)
            _pump(self.app, 160)
            viewport_w = page.scroll.viewport().width()
            for card in page.findChildren(QtWidgets.QFrame, "AppCard"):
                self.assertLessEqual(card.width(), viewport_w + 2)
                for button in card.findChildren(QtWidgets.QPushButton):
                    pos = button.mapTo(card, QPoint(0, 0))
                    self.assertGreaterEqual(pos.x(), 0)
                    self.assertLessEqual(pos.x() + button.width(), card.width() + 2)
                    self.assertGreaterEqual(pos.y(), 0)
                    self.assertLessEqual(pos.y() + button.height(), card.height() + 2)

        page.drawer._on_close()
        _pump(self.app, 80)
        self.assertIsNone(page.drawer._current_key)
        self.assertIsNone(page._selected_identifier)
        self.assertIsNone(page._drawer_sig)

    def test_apps_children_refresh_on_rules_change_search_and_in_place_expand(self):
        self.window.controller.worker.stop()
        _pump(self.app, 60)
        now = time.time()
        app_view = _make_view(
            key_suffix="apps-refresh-audit",
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            remote_host="142.250.72.14",
            local_port=54500,
            fields={
                "protocol": "tcp",
                "src_ip": "10.0.3.1",
                "src_port": 54500,
                "dst_ip": "142.250.72.14",
                "dst_host": "google.com",
                "dst_port": 443,
                "user_id": 1000,
                "process_id": 4242,
                "process_path": "/usr/lib/firefox/firefox",
                "process_command": "/usr/lib/firefox/firefox",
            },
            now=now,
        )
        system_view = _make_view(
            key_suffix="apps-system-audit",
            app_path="",
            app_name="Background process",
            process_pid=777,
            remote_host="198.51.100.55",
            local_port=54501,
            now=now,
        )
        snap = nm.Snapshot(
            timestamp=now,
            hostname="testhost",
            ifaces=["eth0"],
            rx_bps=0.0,
            tx_bps=0.0,
            rx_total=0,
            tx_total=0,
            osn_status="ON",
            connections=[app_view, system_view],
            last_activity=now,
            pending_lookups=0,
        )
        self.controller._on_snapshot(snap)
        self.window._select_page(1)
        _pump(self.app, 140)
        page = self.window.apps_page
        key = next(
            k for k, data in page._apps_by_id.items()
            if data.get("identifier") == "/usr/lib/firefox/firefox"
        )
        # Expanding an app updates in place (no full list render).
        card = page._cards[key]
        with mock.patch.object(page, "_render_apps", wraps=page._render_apps) as render:
            card.expand_button.click()
            _pump(self.app, 100)
            self.assertFalse(render.called)
        self.assertIn(key, page._expanded_apps)
        self.assertFalse(page._children_by_key[key].isHidden())

        children = page._children_by_key[key]
        labels = [lbl.text() for lbl in children.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("No permission" in text for text in labels), labels)

        # A global preset block changes permission_status; expanded children
        # must refresh even though the app's own state stays "waiting".
        rule = build_service_block_rule(SERVICE_BY_KEY["google"])
        self.controller._rules.append(rule)
        self.controller.rules_changed.emit(self.controller.rules)
        _pump(self.app, 140)
        children = page._children_by_key[key]
        labels = [lbl.text() for lbl in children.findChildren(QtWidgets.QLabel)]
        self.assertTrue(any("Blocked" in text for text in labels), labels)

        # Search reveals system/background apps even while collapsed.
        page.set_search("Background")
        _pump(self.app, 100)
        self.assertIsNotNone(page._system_holder)
        self.assertFalse(page._system_holder.isHidden())
        sys_card = next(
            c for c in page.findChildren(QtWidgets.QFrame, "AppCard")
            if not c.app_data.get("identifier")
        )
        self.assertTrue(sys_card.isVisibleTo(page))
        page.set_search("")
        _pump(self.app, 100)
        if page._system_holder is not None:
            self.assertTrue(page._system_holder.isHidden())

    def test_app_card_pending_badge_priority(self):
        data = {
            "key": "/usr/lib/firefox/firefox",
            "identifier": "/usr/lib/firefox/firefox",
            "icon_ident": "/usr/lib/firefox/firefox",
            "args": [],
            "name": "Firefox",
            "description": "Test app",
            "rules": [],
            "live": [],
            "pending_count": 2,
            "state": "blocked",
        }
        card = AppCard(data)
        self.assertEqual(card._badge_label.text(), "Waiting for you")

    def test_settings_stub_compat_mask_refresh_and_restore_button(self):
        class StubSignals(QtCore.QObject):
            status_changed = QtCore.pyqtSignal(object)
            rules_changed = QtCore.pyqtSignal(object)
            mask_changed = QtCore.pyqtSignal(bool)

        class StubController:
            def __init__(self, with_mask_signal=True):
                signals = StubSignals()
                self._signals = signals
                self._status_signal = signals.status_changed
                self._rules_signal = signals.rules_changed
                self._mask_signal = signals.mask_changed
                self.status = {
                    "connected": False,
                    "firewall_running": False,
                    "name": "secret-node-name",
                    "version": "6.6.6",
                    "config": "secret daemon config text",
                }
                self.rules = []
                self.mask = False
                self.socket_uri = "/tmp/secret-gatekeeper.sock"
                self.snapshot = SimpleNamespace(osn_status="secret-process-status")
                self._with_mask_signal = with_mask_signal

            @property
            def status_changed(self):
                return self._status_signal

            @property
            def rules_changed(self):
                return self._rules_signal

            @property
            def mask_changed(self):
                return self._mask_signal if self._with_mask_signal else None

        stub = StubController()
        page = pages.SettingsPage(stub)
        self.assertFalse(page.auto_enabled_check.isEnabled())
        self.assertFalse(page.auto_loopback_check.isEnabled())
        self.assertIn("not available", page.auto_summary.text())
        self.assertEqual(page.toggle_btn.text(), "Restore protection")
        self.assertTrue(page.toggle_btn.isEnabled())
        self.assertIn("secret daemon config text", page.status_details.text())
        # Missing service-block API must not crash and leaves checks read-only.
        page.service_checks["google"].setEnabled(True)
        page._on_service_toggled("google", True)
        self.assertFalse(page.service_checks["google"].isEnabled())

        stub.mask = True
        stub._mask_signal.emit(True)
        details = page.status_details.text()
        self.assertIn("Hidden details", details)
        for secret in (
            "secret-node-name",
            "secret daemon config text",
            "/tmp/secret-gatekeeper.sock",
            "secret-process-status",
        ):
            self.assertNotIn(secret, details)
            self.assertNotIn(secret, page.about_label.text())
        stub.mask = False
        stub._mask_signal.emit(False)
        details = page.status_details.text()
        self.assertIn("secret-node-name", details)
        self.assertIn("secret daemon config text", details)
        self.assertIn("/tmp/secret-gatekeeper.sock", details)

        # Clicking Restore protection still emits the restore request.
        emissions = []
        page.toggle_protection_requested.connect(
            lambda value: emissions.append(value)
        )
        page.toggle_btn.click()
        self.assertEqual(emissions, [False])

        # A minimal stub with none of the optional attributes still constructs.
        class MinimalController:
            status = {"connected": False, "firewall_running": False}
            rules = []
            mask = False

        page2 = pages.SettingsPage(MinimalController())
        self.assertEqual(page2.status_pill.text(), "Protection is off")
        self.assertEqual(page2.toggle_btn.text(), "Restore protection")
        self.assertTrue(page2.toggle_btn.isEnabled())
        self.assertFalse(page2.auto_enabled_check.isEnabled())
        self.assertIn("not available", page2.about_label.text())
        # A stub with a mask_changed signal whose getter returns None works too.
        stub2 = StubController(with_mask_signal=False)
        page3 = pages.SettingsPage(stub2)
        self.assertEqual(page3.status_pill.text(), "Protection is off")

    def test_advanced_dialog_masks_config_and_protection_banner_title(self):
        class Stub:
            mask = True
            rules = []
            snapshot = None
            status = {"config": "secret daemon config text"}

        dialog = widgets.AdvancedDialog(Stub())
        self.assertNotIn("secret daemon config text", dialog._config_view.toPlainText())
        self.assertIn("Hidden", dialog._config_view.toPlainText())
        Stub.mask = False
        dialog.refresh()
        self.assertIn("secret daemon config text", dialog._config_view.toPlainText())

        banner = ProtectionBanner()
        banner.set_state(False, False)
        self.assertEqual(banner.title.text(), "Protection is off")
        banner.set_state(True, False)
        self.assertIn("bypassed", banner.title.text().lower())
        self.assertNotEqual(banner.title.text(), "Protection is off")
        banner.set_state(True, True)
        self.assertEqual(banner.title.text(), "Protection is on")

    def test_theme_tiles_not_clipped_at_1024(self):
        self.window.controller.worker.stop()
        _pump(self.app, 60)
        self.window._select_page(3)
        self.window.resize(1024, 720)
        _pump(self.app, 160)
        page = self.window.settings_page
        for theme_id, tile in page._theme_tiles.items():
            self.assertGreaterEqual(tile.minimumHeight(), 80)
            labels = {l.objectName(): l for l in tile.findChildren(QtWidgets.QLabel)}
            for name in ("ThemeMeta", "ThemeName", "ThemeDesc"):
                label = labels[name]
                self.assertTrue(label.text().strip(), (theme_id, name))
                self.assertGreaterEqual(label.height(), label.fontMetrics().height())
                bottom = label.geometry().bottom()
                self.assertLessEqual(bottom, tile.contentsRect().bottom() + 1, (theme_id, name))
            desc = labels["ThemeDesc"]
            self.assertGreaterEqual(
                desc.height(), desc.heightForWidth(desc.width()), theme_id
            )

    def test_keyboard_accessibility_basics(self):
        view = _secret_view()
        daemon = self.connect_daemon()
        self.window.controller.worker.stop()
        _pump(self.app, 60)
        conn = make_connection("/opt/firefox/firefox-bin", "example.com")
        p_info = SimpleNamespace(token=1, created=time.time(), connection=conn)
        group = PendingGroup(
            group_key=("peer", "kbd"),
            entries=[p_info],
            tokens=[1],
            representative=p_info,
            count=1,
            created=p_info.created,
        )
        widgets_to_check = []
        banner = PendingBanner()
        banner.clicked.connect(lambda: setattr(banner, "_activated", True))
        widgets_to_check.append(("PendingBanner", banner, "clicked"))
        nrow = NetworkRow(view, mask=False)
        nrow.clicked.connect(lambda _k: setattr(nrow, "_activated", True))
        widgets_to_check.append(("NetworkRow", nrow, "clicked"))
        crow = ConnectionRow(view, "Allowed", "allowed", False)
        crow.clicked.connect(lambda _v: setattr(crow, "_activated", True))
        widgets_to_check.append(("ConnectionRow", crow, "clicked"))
        header = AppTreeHeader("app:x", [view], {}, True, False)
        header.toggled.connect(lambda _k: setattr(header, "_activated", True))
        widgets_to_check.append(("AppTreeHeader", header, "clicked"))
        section = TreeSectionHeader("System / background", 1, False)
        section.toggled.connect(lambda _b: setattr(section, "_activated", True))
        widgets_to_check.append(("TreeSectionHeader", section, "clicked"))
        app_card = AppCard(
            {
                "key": "/opt/firefox/firefox-bin",
                "identifier": "/opt/firefox/firefox-bin",
                "icon_ident": "/opt/firefox/firefox-bin",
                "args": [],
                "name": "Firefox",
                "description": "Test app",
                "rules": [],
                "live": [],
                "pending_count": 0,
                "state": "waiting",
            }
        )
        app_card.clicked.connect(lambda _d: setattr(app_card, "_activated", True))
        widgets_to_check.append(("AppCard", app_card, "clicked"))
        pc = PendingCard(self.controller, group, mask=False)
        pc.activated.connect(lambda: setattr(pc, "_activated", True))
        widgets_to_check.append(("PendingCard", pc, "clicked"))

        for name, widget, _signal in widgets_to_check:
            self.assertEqual(widget.focusPolicy() & Qt.StrongFocus, Qt.StrongFocus, name)
            self.assertTrue(widget.accessibleName().strip(), name)
            widget.keyPressEvent(_key_event(Qt.Key_Return))
            self.assertTrue(getattr(widget, "_activated", False), name)

        # Context-menu key emits context_requested on rows / group header.
        contexts = []
        nrow.context_requested.connect(lambda key, pos: contexts.append(("net", key)))
        nrow.keyPressEvent(_key_event(Qt.Key_Menu))
        crow.context_requested.connect(lambda v, pos: contexts.append(("conn", v)))
        crow.keyPressEvent(_key_event(Qt.Key_Menu))
        header.context_requested.connect(lambda v, pos: contexts.append(("header", v)))
        header.keyPressEvent(_key_event(Qt.Key_Menu))
        self.assertEqual([kind for kind, _value in contexts], ["net", "conn", "header"])

        # Space activation works too.
        banner._activated = False
        banner.keyPressEvent(_key_event(Qt.Key_Space))
        self.assertTrue(banner._activated)
        self.assertIsNotNone(daemon)


if __name__ == "__main__":
    unittest.main()
