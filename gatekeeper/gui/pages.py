"""Main content pages: Activity, Apps, Permissions, Settings."""

from __future__ import annotations

import time
from types import SimpleNamespace

from PyQt5 import QtCore, QtWidgets
from PyQt5.QtCore import Qt, pyqtSignal

from ..proto_bridge import (
    ACTION_ALLOW,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_UNTIL_RESTART,
    clone,
)
from ..rules import (
    SCOPE_APP,
    action_label,
    app_identifier_for_rule,
    duration_group,
    duration_label,
    friendly_app_name,
    is_remote_access_identifier,
    rule_sentence,
)
from .appinfo import app_info
from .controller import PendingGroup
from .netwatch_model import (
    ConnectionView,
    Snapshot,
    display_destination,
    display_endpoint,
    display_ptr,
    display_service,
    display_whois,
)
from .widgets import (
    AppCard,
    AppDetailDrawer,
    ConnectionRow,
    FlowLayout,
    InspectorDrawer,
    PendingBanner,
    PendingCard,
    PermissionRow,
    ProtectionBanner,
    clear_layout,
    format_elapsed,
    format_last_seen,
    make_badge,
    masked_rule_sentence,
    preserve_scroll,
    _sampled_rule_scope_label,
)


def _toast_message(toast, text: str, undo=None, duration_ms: int = 10000) -> None:
    try:
        toast(text, undo, duration_ms)
    except Exception:
        pass


def _delete_permission(controller, rule, toast, on_failure=None):
    def done(res):
        if not res.ok:
            _toast_message(toast, f"Couldn't remove permission: {res.error or 'unknown error'}", None, 7000)
            if on_failure:
                on_failure()
            return

        def undo():
            def restored(res2):
                if res2.ok:
                    _toast_message(toast, "Permission restored", None, 4000)
                else:
                    _toast_message(
                        toast,
                        f"Couldn't restore permission: {res2.error or 'unknown error'}",
                        None,
                        7000,
                    )

            controller.restore_rule_async(clone(rule), restored)

        _toast_message(toast, "Permission removed", undo, 10000)

    controller.delete_rule_async(rule, done)


def _toggle_permission(controller, rule, enabled, toast, on_failure=None):
    def done(res):
        if res.ok:
            return
        _toast_message(
            toast,
            f"Couldn't {'turn on' if enabled else 'turn off'} permission: {res.error or 'unknown error'}",
            None,
            7000,
        )
        if on_failure:
            on_failure()

    controller.toggle_rule_async(rule, enabled, done)


def _match_search(haystack_parts, query: str) -> bool:
    if not query:
        return True
    haystack = " ".join(str(p or "") for p in haystack_parts).lower()
    return all(part in haystack for part in query.lower().split())


# ---------------------------------------------------------------------------
# Activity
# ---------------------------------------------------------------------------


class ActivityPage(QtWidgets.QWidget):
    restart_protection_requested = pyqtSignal()
    protection_details_requested = pyqtSignal()

    def __init__(self, controller, toast: callable, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.toast = toast
        self._snapshot: Snapshot | None = None
        self._filter = "all"
        self._search = ""
        self._selected_key = None
        self._inspector_sig = None
        self._parked_keys: set = set()
        self._pending_cards: list[PendingCard] = []
        self._confirmed_shown: dict[str, float] = {}
        self._build_ui()
        self.controller.snapshot_changed.connect(self._on_snapshot)
        self.controller.pending_changed.connect(self._on_pending_changed)
        self.controller.pending_confirmed.connect(self._on_pending_confirmed)
        self.controller.rules_changed.connect(self._on_rules_changed)
        self.controller.mask_changed.connect(self._on_mask_changed)
        self.controller.status_changed.connect(self._on_status_changed)
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)
        self._timer.start()
        self._on_status_changed(self.controller.status)
        self._rebuild_pending()
        self._rebuild_connections()

    # -- construction ------------------------------------------------------

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(8)
        heading = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("Activity")
        title.setObjectName("PageTitle")
        heading.addWidget(title)
        heading.addStretch(1)
        hint = QtWidgets.QLabel("Sending connections can be allowed or blocked · receiving is info only")
        hint.setObjectName("MutedLabel")
        heading.addWidget(hint)
        root.addLayout(heading)
        self.protection_banner = ProtectionBanner()
        self.protection_banner.restart_requested.connect(self.restart_protection_requested.emit)
        self.protection_banner.details_requested.connect(self.protection_details_requested.emit)
        self.protection_banner.setVisible(False)
        root.addWidget(self.protection_banner)

        content = QtWidgets.QHBoxLayout()
        content.setSpacing(12)
        left = QtWidgets.QVBoxLayout()
        left.setSpacing(8)

        self.pending_banner = PendingBanner()
        self.pending_banner.setVisible(False)
        left.addWidget(self.pending_banner)

        self.pending_scroll = QtWidgets.QScrollArea()
        self.pending_scroll.setWidgetResizable(True)
        self.pending_scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.pending_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.pending_scroll.setMaximumHeight(330)
        self.pending_holder = QtWidgets.QWidget()
        self.pending_layout = QtWidgets.QVBoxLayout(self.pending_holder)
        self.pending_layout.setContentsMargins(0, 0, 0, 0)
        self.pending_layout.setSpacing(8)
        self.pending_scroll.setWidget(self.pending_holder)
        self.pending_scroll.setVisible(False)
        left.addWidget(self.pending_scroll)

        self.missed_box = QtWidgets.QFrame()
        self.missed_box.setObjectName("MissedBox")
        missed_layout = QtWidgets.QHBoxLayout(self.missed_box)
        missed_layout.setContentsMargins(12, 7, 12, 7)
        self.missed_label = QtWidgets.QLabel("")
        self.missed_label.setObjectName("MutedLabel")
        self.missed_label.setWordWrap(True)
        missed_layout.addWidget(self.missed_label)
        self.missed_box.setVisible(False)
        left.addWidget(self.missed_box)

        filter_holder = QtWidgets.QWidget()
        filter_row = FlowLayout(filter_holder, 6, 6)
        self._filter_buttons = {}
        for key, label in (
            ("all", "All"),
            ("waiting", "Waiting for you"),
            ("allowed", "Allowed"),
            ("blocked", "Blocked"),
        ):
            btn = QtWidgets.QPushButton(label)
            btn.setObjectName("FilterChip")
            btn.setCheckable(True)
            btn.setAutoDefault(False)
            btn.setChecked(key == "all")
            btn.setSizePolicy(QtWidgets.QSizePolicy.Fixed, QtWidgets.QSizePolicy.Fixed)
            btn.clicked.connect(lambda _checked=False, k=key: self._set_filter(k))
            filter_row.addWidget(btn)
            self._filter_buttons[key] = btn
        left.addWidget(filter_holder)

        self.conn_scroll = QtWidgets.QScrollArea()
        self.conn_scroll.setWidgetResizable(True)
        self.conn_scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.conn_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.conn_holder = QtWidgets.QWidget()
        self.conn_layout = QtWidgets.QVBoxLayout(self.conn_holder)
        self.conn_layout.setContentsMargins(0, 0, 0, 0)
        self.conn_layout.setSpacing(4)
        self.conn_layout.addStretch(1)
        self.conn_scroll.setWidget(self.conn_holder)
        left.addWidget(self.conn_scroll, 1)

        content.addLayout(left, 1)
        self.inspector = InspectorDrawer(self.controller)
        self.inspector.setVisible(False)
        self.inspector.closed.connect(self._on_inspector_closed)
        self.inspector.decision_requested.connect(self._on_inspector_decision)
        content.addWidget(self.inspector, 0)
        root.addLayout(content, 1)

    # -- helpers / state ---------------------------------------------------

    def set_search(self, text: str) -> None:
        self._search = (text or "").strip()
        self._rebuild_pending()
        self._rebuild_connections()

    def _set_filter(self, key: str) -> None:
        self._filter = key
        for k, btn in self._filter_buttons.items():
            btn.setChecked(k == key)
        self._rebuild_connections()

    def _on_status_changed(self, status: dict) -> None:
        connected = bool(status.get("connected"))
        fw = bool(status.get("firewall_running"))
        protected = connected and fw
        self.protection_banner.setVisible(not protected)
        self.protection_banner.set_state(connected, fw)

    def _on_mask_changed(self, _mask: bool) -> None:
        self._inspector_sig = None
        self._rebuild_pending()
        self._rebuild_connections(force_inspector=True)

    def _on_rules_changed(self, _rules) -> None:
        self._inspector_sig = None
        self._rebuild_connections(force_inspector=True)

    def _on_pending_changed(self, pending, missed) -> None:
        self._rebuild_pending()
        self._rebuild_connections(force_inspector=True)

    def _on_snapshot(self, snap: Snapshot) -> None:
        self._snapshot = snap
        self._rebuild_connections()

    def _tick(self) -> None:
        now = time.time()
        for card in list(self._pending_cards):
            try:
                card.update_elapsed(now)
            except RuntimeError:
                pass
        if self.controller.missed:
            self._update_missed()

    def _pending_haystack(self, group: PendingGroup) -> list:
        conn = group.representative.connection
        path = str(getattr(conn, "process_path", "") or "")
        args = list(getattr(conn, "process_args", []) or [])
        info = app_info(path, args) if path else app_info("", [])
        parts = [info.name, info.description, path]
        mask = self.controller.mask
        if not mask:
            try:
                dest = self.controller.resolver.describe_connection(conn, False)
            except Exception:
                dest = ""
            parts.extend(
                [
                    dest,
                    str(getattr(conn, "dst_host", "") or ""),
                    str(getattr(conn, "dst_ip", "") or ""),
                    str(getattr(conn, "dst_port", "") or ""),
                ]
            )
            try:
                info2 = self.controller.resolver.lookup(str(getattr(conn, "dst_ip", "") or ""))
                parts.extend([info2.owner, info2.country, info2.ptr_text, info2.asn])
            except Exception:
                pass
        return parts

    def _rebuild_pending(self) -> None:
        groups = self.controller.pending_groups()
        total_frozen = sum(g.count for g in groups)
        visible_groups = [g for g in groups if _match_search(self._pending_haystack(g), self._search)]
        self.pending_banner.setVisible(bool(groups))
        if groups:
            unique_apps = len(
                {
                    (g.representative.process_path or "hidden")
                    for g in groups
                }
            )
            self.pending_banner.set_summary(len(groups), max(1, unique_apps), total_frozen)
        pending_scroll_pos = self.pending_scroll.verticalScrollBar().value()
        clear_layout(self.pending_layout)
        self._pending_cards = []
        current_keys = {g.group_key for g in groups}
        self._parked_keys &= current_keys
        if visible_groups:
            for group in visible_groups:
                card = PendingCard(
                    self.controller,
                    group,
                    collapsed=group.group_key in self._parked_keys,
                    mask=self.controller.mask,
                )
                card.decided.connect(self._on_pending_decided)
                card.park_toggled.connect(self._on_park_toggled)
                self.pending_layout.addWidget(card)
                self._pending_cards.append(card)
            self.pending_layout.addStretch(1)
        elif groups:
            empty = QtWidgets.QLabel("No waiting requests match your search.")
            empty.setObjectName("MutedLabel")
            self.pending_layout.addWidget(empty)
        self.pending_scroll.setVisible(bool(groups and visible_groups))
        preserve_scroll(self.pending_scroll, pending_scroll_pos)
        self._update_missed()

    def _update_missed(self) -> None:
        missed = list(self.controller.missed)[-3:]
        if not missed:
            self.missed_box.setVisible(False)
            self.missed_label.setText("")
            return
        mask = self.controller.mask
        now = time.time()
        parts = []
        for item in reversed(missed):
            conn = item.connection
            path = str(getattr(conn, "process_path", "") or "")
            args = list(getattr(conn, "process_args", []) or [])
            if not path and args:
                path = args[0]
            info = app_info(path, args) if path else None
            app_name = info.name if info else "An app"
            if mask:
                dest = "Hidden destination"
            else:
                try:
                    dest = self.controller.resolver.describe_connection(conn, False)
                except Exception:
                    dest = "a destination"
            ago = format_elapsed(now - item.missed_at)
            parts.append(f"{app_name} to {dest} ({ago})")
        self.missed_label.setText(
            "No longer waiting: "
            + "; ".join(parts)
            + ". No permission was created or removed."
        )
        self.missed_box.setVisible(True)

    def _on_park_toggled(self, group_key: tuple) -> None:
        if group_key in self._parked_keys:
            self._parked_keys.remove(group_key)
        else:
            self._parked_keys.add(group_key)
        self._rebuild_pending()

    def _on_pending_decided(self, tokens: list, action: str, duration: str, scope: str) -> None:
        res = self.controller.resolve_pending(tokens, action, duration, scope=scope)
        if not res.ok:
            _toast_message(self.toast, f"Couldn't complete decision: {res.error or 'unknown error'}", None, 7000)
            return
        # Success toast/undo is shown only after AskRule confirms the RPC was
        # still active and the daemon actually received the rule.

    def _on_pending_confirmed(self, rule) -> None:
        if rule is None:
            return
        now = time.time()
        name = str(getattr(rule, "name", "") or "")
        last = self._confirmed_shown.get(name, 0.0)
        if name and now - last < 1.5:
            return
        if name:
            self._confirmed_shown[name] = now
            if len(self._confirmed_shown) > 100:
                cutoff = now - 5.0
                self._confirmed_shown = {
                    k: v for k, v in self._confirmed_shown.items() if v >= cutoff
                }
        ident = app_identifier_for_rule(rule)
        app_name = friendly_app_name(ident) if ident else "App"
        action = rule.action
        duration = rule.duration
        if action == "deny":
            if duration == DURATION_ALWAYS:
                msg = f"Blocked {app_name} — Always"
            elif duration == DURATION_UNTIL_RESTART:
                msg = f"Blocked {app_name} while it is open"
            else:
                msg = f"Blocked {app_name}"
        elif duration == DURATION_ONCE:
            msg = f"Allowed {app_name} once"
        elif duration == DURATION_ALWAYS:
            msg = f"Always allowed {app_name}"
        else:
            msg = f"Allowed {app_name} while it is open"
        undo = None
        if duration != DURATION_ONCE:
            rule_copy = clone(rule)

            def undo():
                def done(res2):
                    if res2.ok:
                        _toast_message(self.toast, "Decision undone", None, 4000)
                    else:
                        _toast_message(
                            self.toast,
                            f"Couldn't undo decision: {res2.error or 'unknown error'}",
                            None,
                            7000,
                        )

                self.controller.delete_rule_async(rule_copy.name, done)

        _toast_message(self.toast, msg, undo, 10000)

    # -- connections -------------------------------------------------------

    def _status_for(self, view: ConnectionView):
        return self.controller.permission_status(view)

    def _view_haystack(self, view: ConnectionView, mask: bool) -> list:
        parts = [view.app_name, view.app_description, view.app_path, view.proc_label]
        if not mask:
            parts.extend(
                [
                    view.destination.display_plain,
                    view.destination.owner,
                    view.destination.country,
                    view.destination.asn,
                    view.destination.ptr_text,
                    view.remote_host,
                    view.local_host,
                    view.service_label,
                    view.service_purpose,
                ]
            )
        return parts

    def _rebuild_connections(self, force_inspector: bool = False) -> None:
        snap = self._snapshot
        mask = self.controller.mask
        conns = list(snap.connections) if snap is not None else []
        statuses = {view.key: self._status_for(view) for view in conns}
        counts = {
            "all": len(conns),
            "waiting": len(self.controller.pending_groups()),
            "allowed": sum(1 for _v, (lbl, k) in statuses.items() if k == "allowed"),
            "blocked": sum(1 for _v, (lbl, k) in statuses.items() if k == "blocked"),
        }
        labels = {
            "all": "All",
            "waiting": "Waiting for you",
            "allowed": "Allowed",
            "blocked": "Blocked",
        }
        for key, btn in self._filter_buttons.items():
            btn.setText(f"{labels[key]} ({counts[key]})")
            btn.setChecked(key == self._filter)

        filtered = []
        for view in conns:
            label, kind = statuses[view.key]
            if self._filter == "waiting" and kind != "waiting":
                continue
            if self._filter == "allowed" and kind != "allowed":
                continue
            if self._filter == "blocked" and kind != "blocked":
                continue
            if not _match_search(self._view_haystack(view, mask), self._search):
                continue
            filtered.append(view)

        scroll_pos = self.conn_scroll.verticalScrollBar().value()
        clear_layout(self.conn_layout)
        now = time.time()
        selected_view = None
        if not conns:
            last = ""
            if snap is not None:
                last = time.strftime("%H:%M:%S", time.localtime(snap.last_activity))
            text = "Loading connections…" if snap is None else f"Quiet — no apps online. Last activity: {last}"
            empty = QtWidgets.QLabel(text)
            empty.setObjectName("EmptyState")
            empty.setAlignment(Qt.AlignCenter)
            empty.setWordWrap(True)
            self.conn_layout.addWidget(empty)
            self.conn_layout.addStretch(1)
        elif not filtered:
            empty = QtWidgets.QLabel("No connections match this view.")
            empty.setObjectName("EmptyState")
            empty.setAlignment(Qt.AlignCenter)
            empty.setWordWrap(True)
            self.conn_layout.addWidget(empty)
            self.conn_layout.addStretch(1)
        else:
            for view in filtered:
                label, kind = statuses[view.key]
                row = ConnectionRow(
                    view,
                    label,
                    kind,
                    mask,
                    selected=(view.key == self._selected_key),
                    now=now,
                )
                row.clicked.connect(self._on_row_clicked)
                self.conn_layout.addWidget(row)
                if view.key == self._selected_key:
                    selected_view = view
            self.conn_layout.addStretch(1)
        preserve_scroll(self.conn_scroll, scroll_pos)

        if self._selected_key is not None:
            if selected_view is None:
                # Keep the drawer only while the connection still exists.
                self._selected_key = None
                self._inspector_sig = None
                self.inspector.setVisible(False)
                self.inspector.view = None
            else:
                self._refresh_inspector(selected_view, force=force_inspector)

    def _inspector_signature(self, view: ConnectionView) -> tuple:
        label, kind = self._status_for(view)
        return (
            view.key,
            self.controller.mask,
            label,
            kind,
            display_destination(view, self.controller.mask),
            display_service(view, self.controller.mask),
            len(self.controller.rules),
            round(view.tx_bps, 3),
            round(view.rx_bps, 3),
            view.tx_total,
            view.rx_total,
        )

    def _refresh_inspector(self, view: ConnectionView, force: bool = False) -> None:
        sig = self._inspector_signature(view)
        if not force and sig == self._inspector_sig and self.inspector.view is not None:
            return
        self._inspector_sig = sig
        self.inspector.set_connection(view)

    def _on_row_clicked(self, view: ConnectionView) -> None:
        self._selected_key = view.key
        self._inspector_sig = None
        self.inspector.set_connection(view)
        self._inspector_sig = self._inspector_signature(view)
        self._rebuild_connections()

    def _on_inspector_closed(self) -> None:
        self._selected_key = None
        self._inspector_sig = None
        self._rebuild_connections()

    def _on_inspector_decision(self, view: ConnectionView, action: str, duration: str, scope: str) -> None:
        if view.is_inbound:
            return
        if not view.app_path:
            _toast_message(
                self.toast,
                "This connection belongs to another user or the system, so Gatekeeper cannot create an app permission for it.",
                None,
                7000,
            )
            return
        # If this live row corresponds to one or more frozen AskRule requests,
        # the inspector decision must resolve those pending RPCs (the same
        # lifecycle as the pending card), not create an unrelated rule.
        pending_tokens = self.controller.pending_tokens_for_view(view)
        if pending_tokens:
            res = self.controller.resolve_pending(
                pending_tokens, action, duration, scope=scope
            )
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't complete decision: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
                self._inspector_sig = None
                self._rebuild_connections(force_inspector=True)
            return

        remote_host = view.remote_host
        if remote_host in ("*", "0.0.0.0", "::", "?"):
            remote_host = ""
        args = view.process_command.split() if view.process_command else []
        connection_like = SimpleNamespace(
            process_path=view.app_path,
            process_args=args,
            process_id=view.process_pid or 0,
            dst_host=view.dst_host,
            dst_ip=remote_host,
            dst_port=view.remote_port or 0,
            protocol=view.proto or "",
        )
        app_name = view.app_name

        def done(res):
            self._inspector_sig = None
            self._rebuild_connections(force_inspector=True)
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't create permission: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
                return
            rule = res.rule
            if action == "deny":
                msg = f"Blocked {app_name} for this destination"
            elif duration == DURATION_ONCE:
                msg = f"Allowed {app_name} once"
            elif duration == DURATION_ALWAYS:
                msg = f"Always allowed {app_name}"
            else:
                msg = f"Allowed {app_name} while it is open"
            undo = None
            if rule is not None and duration != DURATION_ONCE:
                rule_copy = clone(rule)

                def undo():
                    def undone(res2):
                        if res2.ok:
                            _toast_message(self.toast, "Permission removed", None, 4000)
                        else:
                            _toast_message(
                                self.toast,
                                f"Couldn't undo: {res2.error or 'unknown error'}",
                                None,
                                7000,
                            )

                    self.controller.delete_rule_async(rule_copy.name, undone)

            _toast_message(self.toast, msg, undo, 10000)

        self.controller.add_rule_from_connection_async(
            connection_like, action, duration, scope, done
        )


# ---------------------------------------------------------------------------
# Apps
# ---------------------------------------------------------------------------


class AppsPage(QtWidgets.QWidget):
    def __init__(self, controller, toast: callable, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.toast = toast
        self._search = ""
        self._snapshot: Snapshot | None = None
        self._selected_identifier = None
        self._apps_by_id: dict = {}
        self._cards: dict = {}
        self._last_apps_sig = None
        self._drawer_sig = None
        self._build_ui()
        self.controller.snapshot_changed.connect(self._on_snapshot)
        self.controller.pending_changed.connect(self._on_pending)
        self.controller.rules_changed.connect(self._on_rules)
        self.controller.mask_changed.connect(self._on_mask)
        self._rebuild()

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(8)
        header_col = QtWidgets.QVBoxLayout()
        title = QtWidgets.QLabel("Apps")
        title.setObjectName("PageTitle")
        header_col.addWidget(title)
        sub = QtWidgets.QLabel(
            "Choose which apps may use the internet. Apps set to “Ask me” will wait for your decision."
        )
        sub.setObjectName("MutedLabel")
        sub.setWordWrap(True)
        header_col.addWidget(sub)
        root.addLayout(header_col)
        content = QtWidgets.QHBoxLayout()
        content.setSpacing(12)
        left = QtWidgets.QVBoxLayout()
        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QtWidgets.QWidget()
        self.list_layout = QtWidgets.QVBoxLayout(holder)
        self.list_layout.setContentsMargins(0, 0, 0, 0)
        self.list_layout.setSpacing(8)
        self.scroll.setWidget(holder)
        left.addWidget(self.scroll, 1)
        content.addLayout(left, 1)
        self.drawer = AppDetailDrawer()
        self.drawer.setVisible(False)
        self.drawer.closed.connect(self._on_drawer_closed)
        self.drawer.toggle_requested.connect(self._on_toggle_permission)
        self.drawer.delete_requested.connect(self._on_delete_permission)
        content.addWidget(self.drawer, 0)
        root.addLayout(content, 1)

    def set_search(self, text: str) -> None:
        self._search = (text or "").strip()
        self._rebuild()

    def _on_snapshot(self, snap: Snapshot) -> None:
        self._snapshot = snap
        # Rebuild cards only when the app set/summary changed; if only live
        # speeds changed, refresh just the open detail drawer. This keeps
        # clicks/focus stable during once-per-second updates.
        apps = self._build_apps()
        self._apps_by_id = {a["key"]: a for a in apps}
        sig = self._apps_signature(apps)
        if sig != self._last_apps_sig:
            self._render_apps(apps, sig)
        else:
            self._refresh_open_drawer()

    def _apps_signature(self, apps: list) -> tuple:
        return tuple(
            (
                a["key"],
                a["identifier"],
                a["name"],
                a["description"],
                a["state"],
                a["pending_count"],
                len(a["rules"]),
                len(a["live"]),
                tuple((r.name, r.enabled, r.action, r.duration) for r in a["rules"]),
            )
            for a in apps
        )

    def _refresh_open_drawer(self, force: bool = False) -> None:
        if self._selected_identifier is None:
            return
        data = self._apps_by_id.get(self._selected_identifier)
        if data is None:
            self._selected_identifier = None
            self._drawer_sig = None
            self.drawer.setVisible(False)
            return
        detail_sig = (
            data["key"],
            self.controller.mask,
            data["state"],
            data["pending_count"],
            tuple(
                (
                    v.key,
                    round(v.tx_bps, 1),
                    round(v.rx_bps, 1),
                    v.tx_total,
                    v.rx_total,
                    v.destination.plain,
                    v.direction,
                )
                for v in data["live"]
            ),
            tuple((r.name, r.enabled, r.action, r.duration) for r in data["rules"]),
        )
        if force or detail_sig != self._drawer_sig:
            self._drawer_sig = detail_sig
            self.drawer.set_app(data, self.controller.mask)

    def _on_pending(self, _p, _m) -> None:
        self._rebuild()

    def _on_rules(self, _r) -> None:
        self._rebuild()

    def _on_mask(self, _mask) -> None:
        self._rebuild()

    def _build_apps(self) -> list:
        controller = self.controller
        mask = controller.mask
        apps: dict[str, dict] = {}

        def ensure(identifier: str, display_ident: str = "", args=()):
            if identifier not in apps:
                info = app_info(display_ident or identifier, list(args))
                apps[identifier] = {
                    "key": identifier,
                    "identifier": identifier,
                    "icon_ident": display_ident or identifier,
                    "args": list(args),
                    "name": info.name,
                    "description": info.description,
                    "rules": [],
                    "live": [],
                    "pending_count": 0,
                }
            return apps[identifier]

        for rule in controller.rules:
            ident = app_identifier_for_rule(rule)
            if not ident:
                continue
            entry = ensure(ident)
            entry["rules"].append(rule)

        for info in controller.pending:
            conn = info.connection
            path = str(getattr(conn, "process_path", "") or "")
            args = list(getattr(conn, "process_args", []) or [])
            if not path and args:
                path = args[0]
            if path:
                entry = ensure(path, path, args)
            else:
                pid = int(getattr(conn, "process_id", 0) or 0)
                if pid:
                    key = f"hidden-pid-{pid}"
                else:
                    token = getattr(info, "token", 0)
                    key = f"hidden-pending-{token}"
                entry = ensure(key)
                entry["identifier"] = ""
                entry["name"] = "System process (hidden)"
                entry["description"] = (
                    "Owned by another user or the system; shown for information only."
                )
            entry["pending_count"] += 1

        conns = list(self._snapshot.connections) if self._snapshot is not None else []
        for view in conns:
            if view.app_path:
                entry = ensure(view.app_path, view.app_path, view.process_command.split() if view.process_command else [])
            else:
                pid = int(view.process_pid or 0)
                key = f"hidden-pid-{pid}" if pid else f"hidden-view-{view.key}"
                entry = ensure(key)
                entry["identifier"] = ""
                entry["name"] = "System process (hidden)"
                entry["description"] = view.app_description or (
                    "Owned by another user or the system; shown for information only."
                )
            entry["live"].append(view)

        result = []
        for key, entry in apps.items():
            ident = entry["identifier"]
            entry["state"] = controller.app_permission_state(ident) if ident else "waiting"
            # Search
            parts = [
                entry["name"],
                entry["description"],
                entry["identifier"],
                *[rule_sentence(r) if not mask else masked_rule_sentence(r, mask) for r in entry["rules"]],
            ]
            if not mask:
                for view in entry["live"]:
                    parts.extend(
                        [
                            view.destination.display_plain,
                            view.destination.owner,
                            view.destination.country,
                            view.remote_host,
                        ]
                    )
            if not _match_search(parts, self._search):
                continue
            # Sort: pending first, then live, then rules-only; name.
            priority = 0 if entry["pending_count"] else (1 if entry["live"] else 2)
            result.append((priority, entry["name"].lower(), entry["identifier"], entry))
        result.sort(key=lambda item: (item[0], item[1], item[2]))
        return [item[3] for item in result]

    def _rebuild(self) -> None:
        apps = self._build_apps()
        self._apps_by_id = {a["key"]: a for a in apps}
        self._render_apps(apps, self._apps_signature(apps))

    def _render_apps(self, apps: list, sig: tuple) -> None:
        self._last_apps_sig = sig
        scroll_pos = self.scroll.verticalScrollBar().value()
        clear_layout(self.list_layout)
        self._cards = {}
        if not apps:
            empty = QtWidgets.QLabel(
                "No apps yet. Apps appear here as they connect or when permissions exist."
                if not self._search
                else "No apps match your search."
            )
            empty.setObjectName("EmptyState")
            empty.setAlignment(Qt.AlignCenter)
            empty.setWordWrap(True)
            self.list_layout.addWidget(empty)
        else:
            for data in apps:
                card = AppCard(data)
                card.clicked.connect(self._on_app_clicked)
                card.master_requested.connect(self._on_master_requested)
                self.list_layout.addWidget(card)
                self._cards[data["key"]] = card
        self.list_layout.addStretch(1)
        preserve_scroll(self.scroll, scroll_pos)
        self._refresh_open_drawer(force=True)

    def _on_app_clicked(self, app_data: dict) -> None:
        key = app_data["key"]
        self._selected_identifier = key
        self._drawer_sig = None
        self._refresh_open_drawer(force=True)

    def _on_drawer_closed(self) -> None:
        self._selected_identifier = None

    def _on_toggle_permission(self, rule, enabled: bool) -> None:
        _toggle_permission(
            self.controller, rule, enabled, self.toast, on_failure=self._rebuild
        )

    def _on_delete_permission(self, rule) -> None:
        _delete_permission(self.controller, rule, self.toast, on_failure=self._rebuild)

    def _on_master_requested(self, identifier: str, state: str) -> None:
        if not identifier:
            _toast_message(self.toast, "This process is hidden; its app path is not available.", None, 6000)
            return
        app_name = friendly_app_name(identifier)
        app_key = None
        for data in self._apps_by_id.values():
            if data["identifier"] == identifier:
                app_name = data["name"]
                app_key = data["key"]
                break
        card = self._cards.get(app_key) if app_key is not None else None
        if card is not None:
            card.set_busy(True)
        previous_rules = [clone(r) for r in self.controller._app_only_rules(identifier)]

        def done(res):
            self._rebuild()
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't update Internet access: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
                return
            if state == "allowed":
                msg = f"Allowed {app_name} to use the internet"
            elif state == "blocked":
                msg = f"Blocked {app_name} from using the internet"
            else:
                msg = f"{app_name} will ask when it connects"
            undo = None
            if state == "waiting":
                if previous_rules:
                    def undo():
                        self._restore_rules_sequentially(previous_rules, 0)
            else:
                new_rule = res.rule
                old = res.previous_rule
                if old is not None:
                    old_copy = clone(old)

                    def undo():
                        def restored(res2):
                            if res2.ok:
                                _toast_message(self.toast, "Internet access restored", None, 4000)
                            else:
                                _toast_message(
                                    self.toast,
                                    f"Couldn't undo: {res2.error or 'unknown error'}",
                                    None,
                                    7000,
                                )

                        self.controller.restore_rule_async(old_copy, restored)
                elif new_rule is not None:
                    rule_name = new_rule.name

                    def undo():
                        def deleted(res2):
                            if res2.ok:
                                _toast_message(self.toast, "Internet access restored", None, 4000)
                            else:
                                _toast_message(
                                    self.toast,
                                    f"Couldn't undo: {res2.error or 'unknown error'}",
                                    None,
                                    7000,
                                )

                        self.controller.delete_rule_async(rule_name, deleted)
            _toast_message(self.toast, msg, undo, 10000)

        self.controller.set_app_permission_async(identifier, state, done)

    def _restore_rules_sequentially(self, rules: list, index: int) -> None:
        if index >= len(rules):
            _toast_message(self.toast, "Internet access restored", None, 4000)
            return

        def restored(res):
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't restore permission: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
                return
            self._restore_rules_sequentially(rules, index + 1)

        self.controller.restore_rule_async(rules[index], restored)


# ---------------------------------------------------------------------------
# Permissions
# ---------------------------------------------------------------------------


class PermissionsPage(QtWidgets.QWidget):
    def __init__(self, controller, toast: callable, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.toast = toast
        self._search = ""
        self._build_ui()
        self.controller.rules_changed.connect(self._rebuild)
        self.controller.mask_changed.connect(self._rebuild)
        self._rebuild()

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(8)
        title = QtWidgets.QLabel("Permissions")
        title.setObjectName("PageTitle")
        root.addWidget(title)
        sub = QtWidgets.QLabel(
            "Every allow/block decision Gatekeeper has a permission for. Turn one off or remove it at any time."
        )
        sub.setObjectName("MutedLabel")
        sub.setWordWrap(True)
        root.addWidget(sub)
        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QtWidgets.QWidget()
        self.list_layout = QtWidgets.QVBoxLayout(holder)
        self.list_layout.setContentsMargins(0, 0, 0, 0)
        self.list_layout.setSpacing(10)
        self.scroll.setWidget(holder)
        root.addWidget(self.scroll, 1)

    def set_search(self, text: str) -> None:
        self._search = (text or "").strip()
        self._rebuild()

    def _rule_search_parts(self, rule) -> list:
        mask = self.controller.mask
        parts = [
            masked_rule_sentence(rule, mask),
            _sampled_rule_scope_label(rule, mask),
            duration_label(rule.duration),
            action_label(rule.action),
        ]
        if not mask:
            # Rule names encode slugs of destinations (for example
            # allow-always-list-sub-example-com) and must not leak into
            # search while the privacy mask is on.
            parts.append(rule.name)
        return parts

    def _rebuild(self, *_args) -> None:
        rules = list(self.controller.rules)
        mask = self.controller.mask
        filtered = [r for r in rules if _match_search(self._rule_search_parts(r), self._search)]
        groups = [
            (
                "Always",
                "Pinned · remembered until you remove them",
                [r for r in filtered if r.enabled and duration_group(r.duration) == "permanent"],
                False,
            ),
            (
                "While app is open",
                "◷ Forgotten when the app or protection service restarts",
                [r for r in filtered if r.enabled and duration_group(r.duration) == "session"],
                True,
            ),
            (
                "Other permissions",
                "Imported temporary permissions",
                [r for r in filtered if r.enabled and duration_group(r.duration) in ("temporary", "once")],
                True,
            ),
            (
                "Turned off",
                "Kept but not enforced",
                [r for r in filtered if not r.enabled],
                True,
            ),
        ]
        scroll_pos = self.scroll.verticalScrollBar().value()
        clear_layout(self.list_layout)
        if not rules:
            empty = QtWidgets.QLabel(
                "No permissions yet. When you allow or block an app on Activity, it appears here."
            )
            empty.setObjectName("EmptyState")
            empty.setAlignment(Qt.AlignCenter)
            empty.setWordWrap(True)
            self.list_layout.addWidget(empty)
        elif not filtered:
            empty = QtWidgets.QLabel("No permissions match your search.")
            empty.setObjectName("EmptyState")
            empty.setAlignment(Qt.AlignCenter)
            empty.setWordWrap(True)
            self.list_layout.addWidget(empty)
        else:
            for heading, subtitle, items, muted in groups:
                if not items:
                    continue
                items.sort(key=lambda r: masked_rule_sentence(r, mask).lower())
                head = QtWidgets.QLabel(heading)
                head.setObjectName("SectionTitle")
                self.list_layout.addWidget(head)
                sub = QtWidgets.QLabel(subtitle)
                sub.setObjectName("MutedLabel")
                sub.setWordWrap(True)
                self.list_layout.addWidget(sub)
                card = QtWidgets.QFrame()
                card.setObjectName("Card")
                card_layout = QtWidgets.QVBoxLayout(card)
                card_layout.setContentsMargins(4, 4, 4, 4)
                card_layout.setSpacing(2)
                for rule in items:
                    row = PermissionRow(rule, mask)
                    row.toggle_requested.connect(self._on_toggle)
                    row.delete_requested.connect(self._on_delete)
                    card_layout.addWidget(row)
                self.list_layout.addWidget(card)
        self.list_layout.addStretch(1)
        preserve_scroll(self.scroll, scroll_pos)

    def _on_toggle(self, rule, enabled: bool) -> None:
        _toggle_permission(
            self.controller, rule, enabled, self.toast, on_failure=self._rebuild
        )

    def _on_delete(self, rule) -> None:
        _delete_permission(self.controller, rule, self.toast, on_failure=self._rebuild)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


class SettingsPage(QtWidgets.QWidget):
    restart_protection_requested = pyqtSignal()
    details_requested = pyqtSignal()
    show_welcome_requested = pyqtSignal()
    toggle_protection_requested = pyqtSignal(bool)

    def __init__(self, controller, parent=None):
        super().__init__(parent)
        self.controller = controller
        self._build_ui()
        self.controller.status_changed.connect(self._update_status)
        self.controller.mask_changed.connect(self._on_mask_changed)
        self.controller.rules_changed.connect(self._on_rules_changed)
        self._update_status(self.controller.status)
        self._on_mask_changed(self.controller.mask)

    def _section_card(self, title: str) -> tuple:
        card = QtWidgets.QFrame()
        card.setObjectName("Card")
        layout = QtWidgets.QVBoxLayout(card)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(8)
        head = QtWidgets.QLabel(title)
        head.setObjectName("SectionTitle")
        layout.addWidget(head)
        return card, layout

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(18, 14, 18, 14)
        outer.setSpacing(8)
        title = QtWidgets.QLabel("Settings")
        title.setObjectName("PageTitle")
        outer.addWidget(title)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(holder)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        scroll.setWidget(holder)
        outer.addWidget(scroll, 1)

        # Protection card
        card, cl = self._section_card("Protection")
        status_row = QtWidgets.QHBoxLayout()
        self.status_pill = QtWidgets.QLabel("Protection is off")
        self.status_pill.setObjectName("StatusPillOff")
        status_row.addWidget(self.status_pill)
        status_row.addStretch(1)
        cl.addLayout(status_row)
        self.status_body = QtWidgets.QLabel("")
        self.status_body.setWordWrap(True)
        cl.addWidget(self.status_body)
        self.status_details = QtWidgets.QLabel("")
        self.status_details.setObjectName("MutedLabel")
        self.status_details.setWordWrap(True)
        self.status_details.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.status_details.setVisible(False)
        cl.addWidget(self.status_details)
        btn_row = QtWidgets.QHBoxLayout()
        self.restart_btn = QtWidgets.QPushButton("Restart protection")
        self.restart_btn.setObjectName("SecondaryButton")
        self.restart_btn.setAutoDefault(False)
        self.restart_btn.clicked.connect(self.restart_protection_requested.emit)
        btn_row.addWidget(self.restart_btn)
        self.details_btn = QtWidgets.QPushButton("Details")
        self.details_btn.setObjectName("GhostButton")
        self.details_btn.setCheckable(True)
        self.details_btn.setAutoDefault(False)
        self.details_btn.toggled.connect(self.status_details.setVisible)
        btn_row.addWidget(self.details_btn)
        self.toggle_btn = QtWidgets.QPushButton("Pause protection…")
        self.toggle_btn.setObjectName("GhostButton")
        self.toggle_btn.setAutoDefault(False)
        self.toggle_btn.clicked.connect(self._on_toggle_clicked)
        btn_row.addWidget(self.toggle_btn)
        btn_row.addStretch(1)
        cl.addLayout(btn_row)
        self._toggle_on = False
        layout.addWidget(card)

        # Mode card
        card, cl = self._section_card("When an app asks for internet")
        self.mode_ask = QtWidgets.QRadioButton("Ask me about new apps (recommended)")
        self.mode_ask.setChecked(True)
        cl.addWidget(self.mode_ask)
        self.mode_watch = QtWidgets.QRadioButton("Watch only — never blocks")
        self.mode_watch.setEnabled(False)
        self.mode_watch.setToolTip(
            "Watch-only mode needs an explicit OpenSnitch daemon policy change and is not enabled yet."
        )
        cl.addWidget(self.mode_watch)
        mode_note = QtWidgets.QLabel(
            "Gatekeeper does not change OpenSnitch's default policy or configuration. "
            "A pending connection always waits for your explicit decision; nothing is "
            "automatically allowed or blocked while you are away. Watch-only mode is "
            "not enabled yet because it needs an explicit daemon policy design."
        )
        mode_note.setObjectName("MutedLabel")
        mode_note.setWordWrap(True)
        cl.addWidget(mode_note)
        layout.addWidget(card)

        # Privacy card
        card, cl = self._section_card("Privacy")
        self.mask_check = QtWidgets.QCheckBox("Hide destination details (privacy mask)")
        self.mask_check.toggled.connect(self._on_mask_toggled)
        cl.addWidget(self.mask_check)
        privacy_note = QtWidgets.QLabel(
            "Hides websites, addresses, owners and history labels behind "
            "“Hidden destination” in Gatekeeper. Decisions still work normally and "
            "your permissions never change. Netwatch's TUI uses the same mask behavior; "
            "press m there to toggle it."
        )
        privacy_note.setObjectName("MutedLabel")
        privacy_note.setWordWrap(True)
        cl.addWidget(privacy_note)
        layout.addWidget(card)

        # Window card
        card, cl = self._section_card("Window and welcome guide")
        close_note = QtWidgets.QLabel(
            "Closing the window keeps Gatekeeper running in the tray so pending "
            "decisions are never lost. Use Quit from the tray menu to exit."
        )
        close_note.setObjectName("MutedLabel")
        close_note.setWordWrap(True)
        cl.addWidget(close_note)
        welcome_btn = QtWidgets.QPushButton("Show welcome guide again")
        welcome_btn.setObjectName("GhostButton")
        welcome_btn.setAutoDefault(False)
        welcome_btn.clicked.connect(self.show_welcome_requested.emit)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(welcome_btn)
        row.addStretch(1)
        cl.addLayout(row)
        layout.addWidget(card)

        # Scope honesty / about card
        card, cl = self._section_card("About Gatekeeper")
        self.about_label = QtWidgets.QLabel("")
        self.about_label.setWordWrap(True)
        self.about_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        cl.addWidget(self.about_label)
        scope = QtWidgets.QLabel(
            "What Gatekeeper controls: OpenSnitch app permissions for outgoing "
            "(sending) connections. Incoming connections are shown read-only because "
            "they require system firewall rules, which Gatekeeper does not edit. "
            "Gatekeeper never changes opensnitchd's configuration or replaces your "
            "existing rules; they are shown as-is in Permissions."
        )
        scope.setObjectName("InfoBox")
        scope.setWordWrap(True)
        cl.addWidget(scope)
        layout.addWidget(card)
        layout.addStretch(1)
        self._update_about()

    def _on_toggle_clicked(self) -> None:
        self.toggle_protection_requested.emit(self._toggle_on)

    def _update_about(self) -> None:
        from .. import __version__

        self.about_label.setText(
            f"Gatekeeper {__version__} · using OpenSnitch protection service "
            f"({self.controller.daemon_version() or 'not connected'})\n"
            f"Socket: {self.controller.socket_uri}"
        )

    def _on_mask_changed(self, mask: bool) -> None:
        self.mask_check.blockSignals(True)
        self.mask_check.setChecked(bool(mask))
        self.mask_check.blockSignals(False)

    def _on_rules_changed(self, _rules) -> None:
        self._update_status(self.controller.status)

    def _on_mask_toggled(self, checked: bool) -> None:
        self.controller.set_mask(checked)

    def _update_status(self, status: dict) -> None:
        connected = bool(status.get("connected"))
        fw = bool(status.get("firewall_running"))
        protected = connected and fw
        self._toggle_on = protected
        if protected:
            self.status_pill.setText("Protection is on")
            self.status_pill.setObjectName("StatusPillOn")
            self.toggle_btn.setText("Pause protection…")
            self.status_body.setText(
                "OpenSnitch is checking outgoing connections and apps will wait for your answer."
            )
        elif connected:
            self.status_pill.setText("Protection is off")
            self.status_pill.setObjectName("StatusPillOff")
            self.toggle_btn.setText("Turn protection back on…")
            self.status_body.setText(
                "OpenSnitch's protection service is connected, but interception is paused. "
                "Apps are not being checked right now."
            )
        else:
            self.status_pill.setText("Protection is off")
            self.status_pill.setObjectName("StatusPillOff")
            self.toggle_btn.setText("Turn protection back on…")
            self.status_body.setText(
                "Gatekeeper is not connected to OpenSnitch's protection service "
                "(opensnitchd). Apps are not being checked right now. Gatekeeper will "
                "never claim protection is on while disconnected."
            )
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)
        name = str(status.get("name") or "").strip()
        version = str(status.get("version") or "").strip()
        bits = [
            f"Connected: {'yes' if connected else 'no'}",
            f"Firewall running: {'yes' if fw else 'no'}",
            f"Daemon: {(name or 'unknown')} {version}".strip(),
            f"Socket: {self.controller.socket_uri}",
            f"Permissions: {len(self.controller.rules)}",
        ]
        snap = self.controller.snapshot
        if snap is not None:
            bits.append(f"OpenSnitch processes: {snap.osn_status}")
        config = str(status.get("config") or "").strip()
        if config:
            bits.append("Daemon config:\n" + config[:2000])
        self.status_details.setText("\n".join(bits))
        self._update_about()
