"""Main content pages: Activity, Apps, Permissions, Settings."""

from __future__ import annotations

import time
from types import SimpleNamespace

from PyQt5 import QtCore, QtWidgets
from PyQt5.QtCore import Qt, pyqtSignal

from .. import netcommon
from ..proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_UNTIL_RESTART,
    clone,
    serialize,
)
from ..appident import app_identity_key
from ..services import (
    LINUX_SERVICES,
    MAJOR_SERVICES,
    SERVICE_BY_KEY,
    ports_label,
)
from ..rules import (
    SCOPE_APP,
    SCOPE_ENDPOINT,
    SCOPE_HOST,
    action_label,
    app_identifier_for_rule,
    duration_group,
    duration_label,
    friendly_app_name,
    is_remote_access_identifier,
    permission_for_connection,
    rule_has_dest_constraint,
    rule_sentence,
)
from . import icons, theme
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
    AppTreeHeader,
    ConnectionRow,
    FlowLayout,
    InspectorDrawer,
    NetworkDetailDrawer,
    NetworkRow,
    PendingBanner,
    PendingCard,
    PendingDecisionDialog,
    PermissionRow,
    PresetTile,
    ThemeTile,
    TreeSectionHeader,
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


def _empty_state_card(text: str, hint: str, icon_kind: str = "shield"):
    card = QtWidgets.QFrame()
    card.setObjectName("EmptyStateCard")
    card.setMinimumWidth(520)
    card.setMaximumWidth(580)
    layout = QtWidgets.QVBoxLayout(card)
    layout.setContentsMargins(18, 18, 18, 16)
    layout.setSpacing(6)
    layout.setAlignment(Qt.AlignCenter)
    icon_label = QtWidgets.QLabel()
    icon_label.setAlignment(Qt.AlignCenter)
    try:
        if icon_kind == "search":
            pix = icons.search_icon("#8a9099", 44).pixmap(44, 44)
        else:
            pix = icons.shield_pixmap("protected", 56)
        if pix is not None and not pix.isNull():
            icon_label.setPixmap(pix)
            layout.addWidget(icon_label)
    except Exception:
        pass
    label = QtWidgets.QLabel(text)
    label.setObjectName("EmptyState")
    label.setAlignment(Qt.AlignCenter)
    label.setWordWrap(False)
    layout.addWidget(label)
    hint_label = QtWidgets.QLabel(hint)
    hint_label.setObjectName("MutedLabel")
    hint_label.setAlignment(Qt.AlignCenter)
    hint_label.setWordWrap(True)
    layout.addWidget(hint_label)
    return card, label


def connection_like_for_view(view: ConnectionView):
    remote_host = view.remote_host
    if remote_host in ("*", "0.0.0.0", "::", "?"):
        remote_host = ""
    args = view.process_command.split() if view.process_command else []
    return SimpleNamespace(
        process_path=view.app_path,
        process_args=args,
        process_id=view.process_pid or 0,
        dst_host=view.dst_host,
        dst_ip=remote_host,
        dst_port=view.remote_port or 0,
        protocol=view.proto or "",
    )


def block_connection_view(controller, view: ConnectionView, scope: str, toast, on_changed=None) -> bool:
    """Create an Always Block permission for a live socket row (undoable).

    Pending AskRule requests matching the row are resolved with the same deny
    decision so the frozen prompt disappears with the rule applied.
    """
    if view.is_inbound or view.is_listening:
        _toast_message(
            toast,
            "Receiving and listening connections are info only — incoming traffic is governed by the system firewall, not app permissions.",
            None,
            7000,
        )
        return False
    if not view.app_path:
        _toast_message(
            toast,
            "This connection belongs to another user or the system, so Gatekeeper cannot create an app permission for it.",
            None,
            7000,
        )
        return False
    app_name = view.app_name or friendly_app_name(view.app_path)
    mask = bool(getattr(controller, "mask", False))
    dest_text = display_destination(view, mask)
    connection_like = connection_like_for_view(view)
    effective_scope = scope
    if effective_scope == SCOPE_ENDPOINT and not connection_like.dst_ip:
        effective_scope = SCOPE_APP
    pending_groups = []
    fn = getattr(controller, "pending_group_tokens_for_view", None)
    if callable(fn):
        try:
            pending_groups = list(fn(view) or [])
        except Exception:
            pending_groups = []
    if pending_groups:
        if effective_scope == SCOPE_ENDPOINT:
            try:
                tokens = set(int(t) for t in pending_groups[0])
                for info in getattr(controller, "pending", []) or []:
                    if int(getattr(info, "token", 0) or 0) in tokens:
                        if not str(
                            getattr(info.connection, "dst_ip", "") or ""
                        ).strip():
                            effective_scope = SCOPE_APP
                        break
            except Exception:
                pass
        try:
            if len(pending_groups) == 1:
                res = controller.resolve_pending(
                    pending_groups[0],
                    "deny",
                    DURATION_ALWAYS,
                    scope=effective_scope,
                    ignore_stale=True,
                )
            else:
                res = controller.resolve_pending_groups(
                    pending_groups,
                    "deny",
                    DURATION_ALWAYS,
                    scope=effective_scope,
                    ignore_stale=True,
                )
        except TypeError:
            try:
                if len(pending_groups) == 1:
                    res = controller.resolve_pending(
                        pending_groups[0],
                        "deny",
                        DURATION_ALWAYS,
                        scope=effective_scope,
                    )
                else:
                    res = controller.resolve_pending_groups(
                        pending_groups,
                        "deny",
                        DURATION_ALWAYS,
                        scope=effective_scope,
                    )
            except Exception as exc:
                _toast_message(toast, f"Couldn't block: {exc}", None, 7000)
                return False
        except Exception as exc:
            _toast_message(toast, f"Couldn't block: {exc}", None, 7000)
            return False
        if not getattr(res, "ok", False):
            _toast_message(
                toast,
                f"Couldn't block: {getattr(res, 'error', None) or 'unknown error'}",
                None,
                7000,
            )
            return False
        if on_changed:
            try:
                on_changed()
            except Exception:
                pass
        return True

    def done(res):
        if on_changed:
            try:
                on_changed()
            except Exception:
                pass
        if not res.ok:
            _toast_message(
                toast,
                f"Couldn't block: {res.error or 'unknown error'}",
                None,
                7000,
            )
            return
        rule = res.rule
        undo = None
        if rule is not None:
            rule_name = rule.name

            def undo():
                def restored(res2):
                    if on_changed:
                        try:
                            on_changed()
                        except Exception:
                            pass
                    _toast_message(
                        toast,
                        "Block removed"
                        if res2.ok
                        else f"Couldn't undo: {res2.error or 'unknown error'}",
                        None,
                        4000 if res2.ok else 7000,
                    )

                controller.delete_rule_async(rule_name, restored)

        if effective_scope == SCOPE_APP:
            msg = f"Blocked {app_name} from using the internet"
        else:
            msg = f"Blocked {app_name} → {dest_text}"
        _toast_message(toast, msg, undo, 10000)

    controller.add_rule_from_connection_async(
        connection_like,
        "deny",
        DURATION_ALWAYS,
        scope=effective_scope,
        callback=done,
    )
    return True


def show_connection_context_menu(parent, controller, view: ConnectionView, mask: bool, toast, pos, on_changed=None) -> bool:
    """Right-click menu for connection lines: quick Block app / destination."""
    menu = QtWidgets.QMenu(parent)
    if view.is_inbound or view.is_listening:
        action = menu.addAction(
            "Info only — receiving connections cannot be blocked here"
        )
        action.setEnabled(False)
    elif not view.app_path:
        action = menu.addAction(
            "System process — shown for information only"
        )
        action.setEnabled(False)
    else:
        app_name = view.app_name or friendly_app_name(view.app_path)
        dest = display_destination(view, mask)
        block_app = menu.addAction(
            f"Block {app_name} from using the internet"
        )
        block_app.setToolTip(
            "Create an Always Block permission for this app. Undo is available in the toast."
        )
        block_dest = None
        if view.remote_host and view.remote_host not in ("*", "0.0.0.0", "::", "?"):
            block_dest = menu.addAction(f"Block {app_name} → {dest}")
            block_dest.setToolTip(
                "Deny this app to this address, port and protocol. Future connections are blocked; an existing socket may linger until the app closes it. Undo is available in the toast."
            )
        menu.addSeparator()
        info = menu.addAction(
            "Blocks future connections — existing sockets may linger until closed"
        )
        info.setEnabled(False)
        chosen = menu.exec_(pos)
        if chosen is block_app:
            block_connection_view(
                controller, view, SCOPE_APP, toast, on_changed=on_changed
            )
            return True
        if block_dest is not None and chosen is block_dest:
            block_connection_view(
                controller,
                view,
                SCOPE_ENDPOINT,
                toast,
                on_changed=on_changed,
            )
            return True
        return False
    menu.addSeparator()
    info = menu.addAction(
        "Incoming traffic is governed by the system firewall, not app permissions"
    )
    info.setEnabled(False)
    menu.exec_(pos)
    return False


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
        self._tree_overrides: dict[str, bool] = {}
        self._last_expanded: dict[str, bool] = {}
        self._group_keys: list[str] = []
        self._conn_structure_sig = None
        self._rows_by_key: dict = {}
        self._headers_by_group: dict = {}
        self._child_holders_by_group: dict = {}
        self._child_layouts_by_group: dict = {}
        self._group_row_keys: dict = {}
        self._conn_context_sig = None
        self._empty_label = None
        self._decision_dialog = None
        self._inspector_busy = False
        self._busy_view_key = None
        self._build_ui()
        self.controller.snapshot_changed.connect(self._on_snapshot)
        self.controller.pending_changed.connect(self._on_pending_changed)
        self.controller.pending_confirmed.connect(self._on_pending_confirmed)
        self.controller.rules_changed.connect(self._on_rules_changed)
        self.controller.mask_changed.connect(self._on_mask_changed)
        self.controller.status_changed.connect(self._on_status_changed)
        if hasattr(self.controller, "auto_state_changed"):
            self.controller.auto_state_changed.connect(self._on_auto_state_changed)
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(1000)
        self._timer.timeout.connect(self._tick)
        self._timer.start()
        self._on_status_changed(self.controller.status)
        self._rebuild_pending()
        self._rebuild_connections()
        self._update_auto_box()

    # -- construction ------------------------------------------------------

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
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
        content.setSpacing(10)
        left = QtWidgets.QVBoxLayout()
        left.setSpacing(6)

        self.pending_banner = PendingBanner()
        self.pending_banner.setVisible(False)
        self.pending_banner.clicked.connect(lambda: self.open_decision_dialog())
        left.addWidget(self.pending_banner)

        self.pending_scroll = QtWidgets.QScrollArea()
        self.pending_scroll.setWidgetResizable(True)
        self.pending_scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.pending_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.pending_scroll.setMaximumHeight(330)
        self.pending_holder = QtWidgets.QWidget()
        self.pending_layout = QtWidgets.QVBoxLayout(self.pending_holder)
        self.pending_layout.setContentsMargins(0, 0, 0, 0)
        self.pending_layout.setSpacing(6)
        self.pending_scroll.setWidget(self.pending_holder)
        self.pending_scroll.setVisible(False)
        left.addWidget(self.pending_scroll)

        self.missed_box = QtWidgets.QFrame()
        self.missed_box.setObjectName("MissedBox")
        missed_layout = QtWidgets.QHBoxLayout(self.missed_box)
        missed_layout.setContentsMargins(10, 5, 10, 5)
        self.missed_label = QtWidgets.QLabel("")
        self.missed_label.setObjectName("MutedLabel")
        self.missed_label.setWordWrap(True)
        missed_layout.addWidget(self.missed_label)
        self.missed_box.setVisible(False)
        left.addWidget(self.missed_box)

        self.auto_box = QtWidgets.QFrame()
        self.auto_box.setObjectName("InfoBox")
        auto_layout = QtWidgets.QHBoxLayout(self.auto_box)
        auto_layout.setContentsMargins(10, 5, 10, 5)
        self.auto_label = QtWidgets.QLabel("")
        self.auto_label.setObjectName("MutedLabel")
        # One clipped line with a full-text tooltip: auto-allow log updates
        # must never reflow the connection list while Gatekeeper is in use.
        self.auto_label.setWordWrap(False)
        self.auto_label.setSizePolicy(
            QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Fixed
        )
        auto_layout.addWidget(self.auto_label)
        self.auto_box.setVisible(False)
        left.addWidget(self.auto_box)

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
        self.expand_all_btn = QtWidgets.QPushButton("Expand all")
        self.expand_all_btn.setObjectName("GhostButton")
        self.expand_all_btn.setAutoDefault(False)
        self.expand_all_btn.clicked.connect(lambda: self._expand_all_groups(True))
        filter_row.addWidget(self.expand_all_btn)
        self.collapse_all_btn = QtWidgets.QPushButton("Collapse all")
        self.collapse_all_btn.setObjectName("GhostButton")
        self.collapse_all_btn.setAutoDefault(False)
        self.collapse_all_btn.clicked.connect(lambda: self._expand_all_groups(False))
        filter_row.addWidget(self.collapse_all_btn)
        left.addWidget(filter_holder)

        self.conn_scroll = QtWidgets.QScrollArea()
        self.conn_scroll.setWidgetResizable(True)
        self.conn_scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.conn_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.conn_holder = QtWidgets.QWidget()
        self.conn_layout = QtWidgets.QVBoxLayout(self.conn_holder)
        self.conn_layout.setContentsMargins(0, 0, 0, 0)
        self.conn_layout.setSpacing(3)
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
        self.conn_scroll.verticalScrollBar().setValue(0)
        self._rebuild_pending()
        self._rebuild_connections()

    def _set_filter(self, key: str) -> None:
        self._filter = key
        for k, btn in self._filter_buttons.items():
            btn.setChecked(k == key)
        self.conn_scroll.verticalScrollBar().setValue(0)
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
        self._update_auto_box()

    def _on_auto_state_changed(self, _state=None) -> None:
        self._update_auto_box()

    def _update_auto_box(self) -> None:
        box = getattr(self, "auto_box", None)
        if box is None:
            return
        state_fn = getattr(self.controller, "auto_state", None)
        state = state_fn() if callable(state_fn) else {}
        decisions = list((state or {}).get("decisions") or [])
        if not decisions:
            if self.auto_label.text():
                self.auto_label.setText("")
            if box.isVisible():
                box.setVisible(False)
            return
        last = decisions[-1]
        total = sum(
            max(1, int(getattr(rec, "count", 1) or 1)) for rec in decisions
        )
        conn = getattr(last, "connection", None)
        try:
            path = str(getattr(conn, "process_path", "") or "")
            args = list(getattr(conn, "process_args", []) or [])
            app_name = app_info(path, args).name if path else "App"
        except Exception:
            app_name = "App"
        if bool(getattr(self.controller, "mask", False)):
            dest = "Hidden destination"
        else:
            dest = str(
                getattr(conn, "dst_host", "")
                or getattr(conn, "dst_ip", "")
                or "a destination"
            )
            try:
                port = int(getattr(conn, "dst_port", 0) or 0)
            except (TypeError, ValueError):
                port = 0
            if port:
                dest = f"{dest}:{port}"
        reason = str(getattr(last, "reason", "") or "")
        text = (
            f"Auto-allowed {total} connection{'s' if total != 1 else ''} this "
            f"session — last: {app_name} → {dest}"
        )
        if reason:
            text += f" · {reason}"
        text += ". Review or clear in Settings → Automatic decisions."
        if self.auto_label.toolTip() != text:
            self.auto_label.setToolTip(text)
        if self.auto_label.text() != text:
            self.auto_label.setText(text)
        if not box.isVisible():
            box.setVisible(True)

    def _on_rules_changed(self, _rules) -> None:
        self._inspector_sig = None
        self._rebuild_connections(force_inspector=True)

    def _on_pending_changed(self, pending, missed) -> None:
        if self._decision_dialog is not None:
            current = {
                g.group_key: g for g in self.controller.pending_groups()
            }
            key = getattr(self._decision_dialog, "_group_key", None)
            group = current.get(key)
            if group is None:
                try:
                    self._decision_dialog.close()
                except Exception:
                    pass
            else:
                try:
                    self._decision_dialog.set_group(group)
                except Exception:
                    pass
        self._rebuild_pending()
        self._rebuild_connections()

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
        if groups:
            self.pending_banner.setVisible(True)
            unique_apps = len(
                {
                    (g.representative.process_path or "hidden")
                    for g in groups
                }
            )
            self.pending_banner.set_summary(len(groups), max(1, unique_apps), total_frozen)
        else:
            self.pending_banner.setVisible(False)
        if not groups and not self._pending_cards and self.pending_layout.count() == 0:
            # Auto-allowed traffic often resolves before it ever needs a card;
            # keep this a true no-op so the Activity page never flashes.
            if self.pending_scroll.isVisible():
                self.pending_scroll.setVisible(False)
            self._update_missed()
            return
        current_keys = {g.group_key for g in groups}
        self._parked_keys &= current_keys
        mask = bool(self.controller.mask)
        visible_keys = [g.group_key for g in visible_groups]
        existing = list(self._pending_cards)
        if (
            visible_groups
            and len(existing) == len(visible_groups)
            and [getattr(card, "group", None).group_key for card in existing]
            == visible_keys
            and all(bool(getattr(card, "mask", False)) == mask for card in existing)
            and all(
                bool(getattr(card, "collapsed", False))
                == (group.group_key in self._parked_keys)
                for card, group in zip(existing, visible_groups)
            )
        ):
            # Retry counts / token lists changed for the same waiting groups:
            # update each card in place instead of destroying and recreating it.
            for card, group in zip(existing, visible_groups):
                card.update_group(group)
            self.pending_scroll.setVisible(True)
            self._update_missed()
            return
        pending_scroll_pos = self.pending_scroll.verticalScrollBar().value()
        self.pending_holder.setUpdatesEnabled(False)
        try:
            clear_layout(self.pending_layout)
            self._pending_cards = []
            if visible_groups:
                for group in visible_groups:
                    card = PendingCard(
                        self.controller,
                        group,
                        collapsed=group.group_key in self._parked_keys,
                        mask=mask,
                    )
                    card.decided.connect(self._on_pending_decided)
                    card.park_toggled.connect(self._on_park_toggled)
                    card.activated.connect(
                        lambda k=group.group_key: self.open_decision_dialog(k)
                    )
                    self.pending_layout.addWidget(card)
                    self._pending_cards.append(card)
                self.pending_layout.addStretch(1)
            elif groups:
                empty = QtWidgets.QLabel("No waiting requests match your search.")
                empty.setObjectName("MutedLabel")
                self.pending_layout.addWidget(empty)
        finally:
            self.pending_holder.setUpdatesEnabled(True)
        self.pending_scroll.setVisible(bool(groups))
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
            app_name = info.name if info else "Background process"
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
        # Remove the alert card/banner immediately; confirmation toast and
        # undo still appear only after AskRule confirms the daemon received it.
        self._rebuild_pending()
        self._rebuild_connections(force_inspector=True)

    # -- alert decision dialog --------------------------------------------

    def open_decision_dialog(self, group_key=None):
        groups = self.controller.pending_groups()
        if not groups:
            return None
        group = None
        if group_key is not None:
            for candidate in groups:
                if candidate.group_key == group_key:
                    group = candidate
                    break
        if group is None:
            group = groups[0]
        old = self._decision_dialog
        if old is not None:
            try:
                old.close()
                old.deleteLater()
            except Exception:
                pass
            self._decision_dialog = None
        dialog = PendingDecisionDialog(
            self.controller, group, self.controller.mask, self
        )
        dialog._group_key = group.group_key
        self._decision_dialog = dialog
        dialog.decided.connect(
            lambda tokens, action, duration, scope, d=dialog: self._on_dialog_decided(
                d, tokens, action, duration, scope
            )
        )
        dialog.finished.connect(
            lambda _result, d=dialog: self._clear_decision_dialog(d)
        )
        # Make sure this modal dialog is visible even when the main window is
        # in the tray: open_window already shows it before this call.
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()
        return dialog

    def _clear_decision_dialog(self, dialog) -> None:
        if self._decision_dialog is dialog:
            self._decision_dialog = None
        try:
            dialog.deleteLater()
        except Exception:
            pass

    def _on_dialog_decided(self, dialog, tokens, action, duration, scope) -> None:
        res = self.controller.resolve_pending(tokens, action, duration, scope=scope)
        if not res.ok:
            dialog.reset_busy()
            _toast_message(
                self.toast,
                f"Couldn't complete decision: {res.error or 'unknown error'}",
                None,
                7000,
            )
            return
        self._rebuild_pending()
        self._rebuild_connections(force_inspector=True)
        try:
            if dialog.isVisible():
                dialog.accept()
        except Exception:
            pass

    def _on_tree_toggled(self, group_key: str) -> None:
        current = self._last_expanded.get(group_key, False)
        self._tree_overrides[group_key] = not current
        self._rebuild_connections()

    def _expand_all_groups(self, expanded: bool) -> None:
        for key in self._group_keys:
            self._tree_overrides[key] = bool(expanded)
        self._rebuild_connections()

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
            label = f"{labels[key]} ({counts[key]})"
            if btn.text() != label:
                btn.setText(label)
            if btn.isChecked() != (key == self._filter):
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

        now = time.time()
        grouped: dict[str, list[ConnectionView]] = {}
        for view in filtered:
            if view.app_path:
                args = view.process_command.split() if view.process_command else []
                ident_key = app_identity_key(view.app_path, args, view.app_name)
                group_key = f"app:{ident_key}"
            else:
                # One quiet, collapsed bucket for system/root traffic
                # instead of a wall of "unknown process" rows.
                group_key = "system-background"
            grouped.setdefault(group_key, []).append(view)
        ordered_keys = [k for k in grouped if k != "system-background"]
        if "system-background" in grouped:
            ordered_keys.append("system-background")
        expanded_by_group: dict[str, bool] = {}
        force_expand = bool(self._search) or self._filter != "all"
        for group_key in ordered_keys:
            views = grouped[group_key]
            if force_expand or any(v.key == self._selected_key for v in views):
                expanded_by_group[group_key] = True
            else:
                expanded_by_group[group_key] = self._tree_overrides.get(
                    group_key, False
                )

        structure_sig = (
            self._filter,
            self._search,
            mask,
            self._selected_key,
            bool(conns),
            bool(filtered),
            tuple((view.key, statuses[view.key]) for view in filtered),
            tuple((key, expanded_by_group[key]) for key in ordered_keys),
            tuple(
                (
                    view.app_name,
                    view.is_remote_access,
                    view.is_listening,
                    view.is_inbound,
                    view.direction,
                )
                for view in filtered
            ),
        )

        # Snapshot updates arrive every second (speeds, last-seen, WHOIS
        # enrichment).  Keep the existing widgets and update their text in
        # place when the structure hasn't changed; rebuilding the whole tree
        # every second caused visible flashing.
        if (
            structure_sig == self._conn_structure_sig
            and self._conn_structure_sig is not None
        ):
            latest = {view.key: view for view in filtered}
            for key, row in self._rows_by_key.items():
                view = latest.get(key)
                if view is not None:
                    row.update_live(view, now)
            for group_key, header in self._headers_by_group.items():
                views = grouped.get(group_key)
                if views:
                    header.update_live(views)
            if not conns and self._empty_label is not None:
                last = ""
                if snap is not None:
                    last = time.strftime(
                        "%H:%M:%S", time.localtime(snap.last_activity)
                    )
                text = (
                    "Loading connections…"
                    if snap is None
                    else f"Quiet — no apps online. Last activity: {last}"
                )
                if self._empty_label.text() != text:
                    self._empty_label.setText(text)
            if self._selected_key is not None:
                selected = latest.get(self._selected_key)
                if selected is not None:
                    self._refresh_inspector(selected, force=force_inspector)
            return

        # Connection churn (browsers opening/closing sockets) changes the
        # structure signature every second, but the app groups stay the same.
        # Update headers and rows in place in that common case instead of
        # destroying/recreating the whole tree (which visibly flashed).
        incremental_context = (
            self._filter,
            self._search,
            mask,
            self._selected_key,
            bool(conns),
            bool(filtered),
        )
        if (
            filtered
            and ordered_keys
            and self._conn_context_sig == incremental_context
            and self._group_keys == ordered_keys
            and all(k in self._headers_by_group for k in ordered_keys)
            and all(k in self._child_layouts_by_group for k in ordered_keys)
        ):
            latest = {view.key: view for view in filtered}
            if self._selected_key is None or self._selected_key in latest:
                for group_key in ordered_keys:
                    views = grouped[group_key]
                    expanded = expanded_by_group[group_key]
                    statuses_subset = statuses
                    header = self._headers_by_group[group_key]
                    title = (
                        "System / background"
                        if group_key == "system-background"
                        else ""
                    )
                    header.update_data(
                        views, statuses_subset, expanded, mask, title=title
                    )
                    target_keys = [v.key for v in views]
                    if self._group_row_keys.get(group_key) == target_keys:
                        for view in views:
                            row = self._rows_by_key.get(view.key)
                            if row is None:
                                continue
                            label, kind = statuses[view.key]
                            row.update_status(label, kind)
                            row.update_live(view, now)
                    else:
                        child_layout = self._child_layouts_by_group[group_key]
                        row_holder = self._child_holders_by_group.get(group_key)
                        if row_holder is not None:
                            row_holder.setUpdatesEnabled(False)
                        try:
                            clear_layout(child_layout)
                            for view in views:
                                label, kind = statuses[view.key]
                                row = ConnectionRow(
                                    view,
                                    label,
                                    kind,
                                    mask,
                                    selected=(view.key == self._selected_key),
                                    now=now,
                                    show_app=False,
                                )
                                row.clicked.connect(self._on_row_clicked)
                                row.context_requested.connect(
                                    self._on_row_context_menu
                                )
                                child_layout.addWidget(row)
                                self._rows_by_key[view.key] = row
                        finally:
                            if row_holder is not None:
                                row_holder.setUpdatesEnabled(True)
                        self._group_row_keys[group_key] = target_keys
                        # Drop stale row references from this group.
                        for key in list(self._rows_by_key):
                            if key not in latest:
                                self._rows_by_key.pop(key, None)
                    holder = self._child_holders_by_group.get(group_key)
                    if holder is not None and holder.isHidden() != (not expanded):
                        holder.setVisible(expanded)
                self._group_keys = ordered_keys
                self._last_expanded = expanded_by_group
                self._conn_structure_sig = structure_sig
                if self._selected_key is not None:
                    selected = latest.get(self._selected_key)
                    if selected is not None:
                        self._refresh_inspector(selected, force=force_inspector)
                return

        self._conn_structure_sig = structure_sig
        self._conn_context_sig = incremental_context
        scroll_pos = self.conn_scroll.verticalScrollBar().value()
        self.conn_holder.setUpdatesEnabled(False)
        try:
            self._rebuild_connections_full(
                snap,
                conns,
                filtered,
                grouped,
                ordered_keys,
                expanded_by_group,
                statuses,
                mask,
                now,
                force_inspector,
                scroll_pos,
            )
        finally:
            self.conn_holder.setUpdatesEnabled(True)

    def _rebuild_connections_full(
        self,
        snap,
        conns,
        filtered,
        grouped,
        ordered_keys,
        expanded_by_group,
        statuses,
        mask,
        now,
        force_inspector,
        scroll_pos,
    ) -> None:
        clear_layout(self.conn_layout)
        self._rows_by_key = {}
        self._headers_by_group = {}
        self._child_holders_by_group = {}
        self._child_layouts_by_group = {}
        self._group_row_keys = {}
        self._empty_label = None
        selected_view = None
        if not conns:
            last = ""
            if snap is not None:
                last = time.strftime("%H:%M:%S", time.localtime(snap.last_activity))
            text = "Loading connections…" if snap is None else f"Quiet — no apps online. Last activity: {last}"
            card, empty = _empty_state_card(
                text,
                "Apps will appear here as soon as they make a connection.",
                "shield",
            )
            self._empty_label = empty
            self.conn_layout.addWidget(card, 0, Qt.AlignHCenter | Qt.AlignTop)
            self.conn_layout.addStretch(1)
        elif not filtered:
            card, empty = _empty_state_card(
                "No connections match this view.",
                "Try another filter or clear the search.",
                "search",
            )
            self._empty_label = empty
            self.conn_layout.addWidget(card, 0, Qt.AlignHCenter | Qt.AlignTop)
            self.conn_layout.addStretch(1)
        else:
            self._group_keys = ordered_keys
            self._last_expanded = expanded_by_group
            for group_key in ordered_keys:
                views = grouped[group_key]
                expanded = expanded_by_group[group_key]
                header = AppTreeHeader(
                    group_key,
                    views,
                    statuses,
                    expanded,
                    mask,
                    title=(
                        "System / background"
                        if group_key == "system-background"
                        else ""
                    ),
                )
                header.toggled.connect(self._on_tree_toggled)
                header.context_requested.connect(self._on_row_context_menu)
                self._headers_by_group[group_key] = header
                self.conn_layout.addWidget(header)
                child_holder = QtWidgets.QWidget()
                child_layout = QtWidgets.QVBoxLayout(child_holder)
                child_layout.setContentsMargins(24, 0, 0, 0)
                child_layout.setSpacing(3)
                for view in views:
                    label, kind = statuses[view.key]
                    row = ConnectionRow(
                        view,
                        label,
                        kind,
                        mask,
                        selected=(view.key == self._selected_key),
                        now=now,
                        show_app=False,
                    )
                    row.clicked.connect(self._on_row_clicked)
                    row.context_requested.connect(self._on_row_context_menu)
                    child_layout.addWidget(row)
                    self._rows_by_key[view.key] = row
                    if view.key == self._selected_key:
                        selected_view = view
                child_holder.setVisible(expanded)
                self._child_holders_by_group[group_key] = child_holder
                self._child_layouts_by_group[group_key] = child_layout
                self._group_row_keys[group_key] = [v.key for v in views]
                self.conn_layout.addWidget(child_holder)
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
        )

    def _refresh_inspector(self, view: ConnectionView, force: bool = False) -> None:
        sig = self._inspector_signature(view)
        if not force and sig == self._inspector_sig and self.inspector.view is not None:
            # Speeds/transferred totals update every second; change the label
            # text in place instead of rebuilding the whole drawer.
            self.inspector.update_live(view)
            return
        self._inspector_sig = sig
        self.inspector.set_busy(self._inspector_busy, self._busy_view_key)
        self.inspector.set_connection(view)

    def _on_row_clicked(self, view: ConnectionView) -> None:
        self._selected_key = view.key
        self._inspector_sig = None
        self.inspector.set_busy(self._inspector_busy, self._busy_view_key)
        self.inspector.set_connection(view)
        self._inspector_sig = self._inspector_signature(view)
        self._rebuild_connections()

    def _on_row_context_menu(self, view: ConnectionView, pos) -> None:
        show_connection_context_menu(
            self,
            self.controller,
            view,
            self.controller.mask,
            self.toast,
            pos,
            on_changed=lambda: self._rebuild_connections(force_inspector=True),
        )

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
        if self._inspector_busy:
            return
        self._inspector_busy = True
        self._busy_view_key = view.key
        self.inspector.set_busy(True, view.key)

        def finish_busy() -> None:
            self._inspector_busy = False
            self._busy_view_key = None
            self.inspector.set_busy(False)

        # If this live row corresponds to one or more frozen AskRule requests,
        # the inspector decision must resolve those pending RPCs (the same
        # lifecycle as the pending card), not create an unrelated rule.
        # A row can match several pending groups (for example with and without
        # a DNS hostname); resolve them together with one de-duplicated rule.
        pending_groups = self.controller.pending_group_tokens_for_view(view)
        if pending_groups:
            if len(pending_groups) == 1:
                res = self.controller.resolve_pending(
                    pending_groups[0],
                    action,
                    duration,
                    scope=scope,
                    ignore_stale=True,
                )
            else:
                res = self.controller.resolve_pending_groups(
                    pending_groups,
                    action,
                    duration,
                    scope=scope,
                    ignore_stale=True,
                )
            finish_busy()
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
            finish_busy()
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
                if scope == SCOPE_APP:
                    msg = f"Blocked {app_name} from using the internet"
                else:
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
# Network (Netwatch-style live socket dashboard)
# ---------------------------------------------------------------------------


class NetworkPage(QtWidgets.QWidget):
    """Clean GUI take on the desktop Netwatch TUI.

    Shows interface RX/TX rates and totals, colour-coded socket sections
    (Inbound, Outbound, UDP / other), WHOIS/owner labels, pause/refresh and
    privacy mask, plus a read-only socket detail panel.  Right-click a row to
    block the app or that exact destination.
    """

    SECTIONS = (
        ("inbound", "INBOUND"),
        ("outbound", "OUTBOUND"),
        ("other", "UDP / OTHER"),
    )
    FILTERS = (
        ("all", "All"),
        ("inbound", "Inbound"),
        ("outbound", "Outbound"),
        ("other", "UDP / other"),
    )
    COLUMN_STRETCH = (30, 22, 22, 20, 24, 13)

    def __init__(self, controller, toast: callable, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.toast = toast
        self._search = ""
        self._filter = "all"
        self._paused = False
        try:
            self._raw_snapshot = controller.snapshot
        except Exception:
            self._raw_snapshot = None
        self._snapshot = self._raw_snapshot
        self._rows: dict = {}
        self._section_row_keys: dict = {key: [] for key, _ in self.SECTIONS}
        self._selected_key = None
        self._detail_sig = None
        self._filter_buttons: dict = {}
        self._section_frames: dict = {}
        self._section_titles: dict = {}
        self._section_meta: dict = {}
        self._section_rows_layouts: dict = {}
        self._section_empty: dict = {}
        self._stat_values: dict = {}
        self._stat_subs: dict = {}
        self._service_notes_card = None
        self._service_notes_label = None
        self._build_ui()
        self.controller.snapshot_changed.connect(self._on_snapshot)
        self.controller.mask_changed.connect(self._on_mask_changed)
        self._update_view()

    # -- construction ------------------------------------------------------

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
        heading = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("Network")
        title.setObjectName("PageTitle")
        heading.addWidget(title)
        heading.addStretch(1)
        hint = QtWidgets.QLabel(
            "Live sockets, interfaces and throughput — right-click a row to block"
        )
        hint.setObjectName("MutedLabel")
        heading.addWidget(hint)
        root.addLayout(heading)

        stats_row = QtWidgets.QHBoxLayout()
        stats_row.setSpacing(8)
        for key, label in (
            ("iface", "INTERFACE"),
            ("rx", "DOWNLOAD // RX"),
            ("tx", "UPLOAD // TX"),
            ("snapshot", "SNAPSHOT"),
        ):
            card = QtWidgets.QFrame()
            card.setObjectName("NetworkStat")
            card_layout = QtWidgets.QVBoxLayout(card)
            card_layout.setContentsMargins(9, 5, 9, 5)
            card_layout.setSpacing(1)
            head = QtWidgets.QLabel(label)
            head.setObjectName("NetworkStatLabel")
            card_layout.addWidget(head)
            value = QtWidgets.QLabel("—")
            value.setObjectName("NetworkStatValue")
            value.setSizePolicy(
                QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred
            )
            card_layout.addWidget(value)
            sub = QtWidgets.QLabel("")
            sub.setObjectName("NetworkStatSub")
            sub.setSizePolicy(
                QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred
            )
            card_layout.addWidget(sub)
            stats_row.addWidget(card, 1)
            self._stat_values[key] = value
            self._stat_subs[key] = sub
        root.addLayout(stats_row)

        controls = QtWidgets.QHBoxLayout()
        controls.setSpacing(6)
        filter_holder = QtWidgets.QWidget()
        filter_holder.setSizePolicy(
            QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
        )
        filter_flow = FlowLayout(filter_holder, 6, 5)
        for key, label in self.FILTERS:
            btn = QtWidgets.QPushButton(label)
            btn.setObjectName("FilterChip")
            btn.setCheckable(True)
            btn.setAutoDefault(False)
            btn.setChecked(key == "all")
            btn.setSizePolicy(
                QtWidgets.QSizePolicy.Fixed, QtWidgets.QSizePolicy.Fixed
            )
            btn.clicked.connect(lambda _checked=False, k=key: self._set_filter(k))
            filter_flow.addWidget(btn)
            self._filter_buttons[key] = btn
        controls.addWidget(filter_holder, 1)
        self.pause_btn = QtWidgets.QPushButton("Pause")
        self.pause_btn.setObjectName("GhostButton")
        self.pause_btn.setCheckable(True)
        self.pause_btn.setAutoDefault(False)
        self.pause_btn.setToolTip("Freeze the display without stopping Gatekeeper")
        self.pause_btn.clicked.connect(self._toggle_pause)
        controls.addWidget(self.pause_btn)
        self.refresh_btn = QtWidgets.QPushButton("Refresh")
        self.refresh_btn.setObjectName("GhostButton")
        self.refresh_btn.setAutoDefault(False)
        self.refresh_btn.setToolTip("Force a fresh network sample now")
        self.refresh_btn.clicked.connect(self._force_refresh)
        controls.addWidget(self.refresh_btn)
        root.addLayout(controls)

        content = QtWidgets.QHBoxLayout()
        content.setSpacing(10)
        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QtWidgets.QWidget()
        self.list_layout = QtWidgets.QVBoxLayout(holder)
        self.list_layout.setContentsMargins(0, 0, 4, 0)
        self.list_layout.setSpacing(6)
        for key, title in self.SECTIONS:
            frame = QtWidgets.QFrame()
            frame.setObjectName("NetworkSectionCard")
            frame_layout = QtWidgets.QVBoxLayout(frame)
            frame_layout.setContentsMargins(10, 7, 10, 7)
            frame_layout.setSpacing(4)
            head_row = QtWidgets.QHBoxLayout()
            head_row.setSpacing(8)
            title_label = QtWidgets.QLabel(title)
            title_label.setObjectName("NetworkSectionTitle")
            head_row.addWidget(title_label)
            meta_label = QtWidgets.QLabel("")
            meta_label.setObjectName("NetworkSectionMeta")
            head_row.addWidget(meta_label)
            head_row.addStretch(1)
            frame_layout.addLayout(head_row)
            col_header = QtWidgets.QHBoxLayout()
            col_header.setContentsMargins(8, 0, 8, 0)
            col_header.setSpacing(10)
            for text, stretch in zip(
                ("PROCESS", "LOCAL", "REMOTE", "SERVICE", "OWNER / WHOIS", "STATE"),
                self.COLUMN_STRETCH,
            ):
                col_label = QtWidgets.QLabel(text)
                col_label.setObjectName("NetworkColHeader")
                col_label.setSizePolicy(
                    QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred
                )
                col_header.addWidget(col_label, stretch)
            frame_layout.addLayout(col_header)
            rows_layout = QtWidgets.QVBoxLayout()
            rows_layout.setContentsMargins(0, 0, 0, 0)
            rows_layout.setSpacing(0)
            frame_layout.addLayout(rows_layout)
            empty = QtWidgets.QLabel("(none)")
            empty.setObjectName("MutedLabel")
            frame_layout.addWidget(empty)
            self.list_layout.addWidget(frame)
            self._section_frames[key] = frame
            self._section_titles[key] = title_label
            self._section_meta[key] = meta_label
            self._section_rows_layouts[key] = rows_layout
            self._section_empty[key] = empty

        notes_card = QtWidgets.QFrame()
        notes_card.setObjectName("NetworkSectionCard")
        notes_layout = QtWidgets.QVBoxLayout(notes_card)
        notes_layout.setContentsMargins(10, 7, 10, 7)
        notes_layout.setSpacing(3)
        notes_title = QtWidgets.QLabel("SERVICE NOTES")
        notes_title.setObjectName("NetworkSectionTitle")
        notes_layout.addWidget(notes_title)
        notes_label = QtWidgets.QLabel("")
        notes_label.setObjectName("MutedLabel")
        notes_label.setWordWrap(True)
        notes_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        notes_layout.addWidget(notes_label)
        self.list_layout.addWidget(notes_card)
        self._service_notes_card = notes_card
        self._service_notes_label = notes_label
        self.list_layout.addStretch(1)
        self.scroll.setWidget(holder)
        content.addWidget(self.scroll, 1)

        self.detail = NetworkDetailDrawer()
        self.detail.setVisible(False)
        self.detail.closed.connect(self._on_detail_closed)
        content.addWidget(self.detail, 0)
        root.addLayout(content, 1)

    # -- helpers -----------------------------------------------------------

    @staticmethod
    def _set_label(label: QtWidgets.QLabel, text: str, tooltip: str = None) -> None:
        text = str(text or "")
        if label.text() != text:
            label.setText(text)
        if tooltip is not None and label.toolTip() != tooltip:
            label.setToolTip(tooltip)

    def _section_for_view(self, view: ConnectionView) -> str:
        category = str(getattr(view, "category", "") or "")
        if category in ("inbound", "inbound_listen"):
            return "inbound"
        if category == "outbound":
            return "outbound"
        return "other"

    def _view_haystack(self, view: ConnectionView, mask: bool) -> list:
        parts = [
            view.app_name,
            view.app_path,
            view.proc_label,
            str(view.process_pid or ""),
            str(view.process_user or ""),
            str(view.proto or ""),
            str(view.state or ""),
            view.direction,
            view.service_label,
        ]
        if not mask:
            parts.extend(
                [
                    view.local_host,
                    str(view.local_port or ""),
                    view.remote_host,
                    str(view.remote_port or ""),
                    view.destination.display_plain,
                    view.destination.owner,
                    view.destination.country,
                    view.destination.asn,
                    view.destination.ptr_text,
                    view.destination.category_label,
                    view.service_purpose,
                    view.dst_host,
                ]
            )
        return parts

    def _find_view(self, key):
        snap = self._snapshot
        if snap is None:
            return None
        for view in getattr(snap, "connections", []) or []:
            if view.key == key:
                return view
        return None

    def _detail_signature(self, view: ConnectionView, mask: bool) -> tuple:
        dest = view.destination
        return (
            view.key,
            bool(mask),
            view.app_name,
            view.app_description,
            view.app_path,
            view.process_command,
            view.process_user,
            view.direction,
            view.proto,
            view.state,
            view.is_loopback,
            view.is_remote_access,
            view.service_label,
            view.service_purpose,
            dest.display_plain,
            dest.owner,
            dest.country,
            dest.asn,
            dest.ptr_state,
            dest.ptr_text,
            dest.whois_state,
            dest.category_label,
        )

    # -- public controls ---------------------------------------------------

    def set_search(self, text: str) -> None:
        self._search = (text or "").strip()
        self.scroll.verticalScrollBar().setValue(0)
        self._update_view()

    def _set_filter(self, key: str) -> None:
        self._filter = key
        for k, btn in self._filter_buttons.items():
            if btn.isChecked() != (k == key):
                btn.setChecked(k == key)
        self.scroll.verticalScrollBar().setValue(0)
        self._update_view()

    def refresh_now(self) -> None:
        """Pick up the controller's latest snapshot (when unhidden/resumed)."""
        try:
            latest = self.controller.snapshot
        except Exception:
            latest = None
        if latest is not None:
            self._raw_snapshot = latest
            if not self._paused:
                self._snapshot = latest
        self._update_view()

    def _toggle_pause(self) -> None:
        self._paused = not self._paused
        self.pause_btn.setText("Resume" if self._paused else "Pause")
        self.pause_btn.setChecked(self._paused)
        if not self._paused:
            if self._raw_snapshot is not None:
                self._snapshot = self._raw_snapshot
            try:
                self.controller.worker.request_refresh()
            except Exception:
                pass
        self._update_view()

    def _force_refresh(self) -> None:
        self._paused = False
        self.pause_btn.setChecked(False)
        self.pause_btn.setText("Pause")
        if self._raw_snapshot is not None:
            self._snapshot = self._raw_snapshot
        try:
            self.controller.worker.request_refresh()
        except Exception:
            pass
        self._update_view()

    # -- signals -----------------------------------------------------------

    def _on_snapshot(self, snap) -> None:
        self._raw_snapshot = snap
        if self._paused:
            return
        self._snapshot = snap
        self._update_view()

    def _on_mask_changed(self, _mask: bool) -> None:
        self._update_view()

    def _on_row_clicked(self, key) -> None:
        self._selected_key = key
        for row_key, row in self._rows.items():
            row.set_selected(row_key == key)
        view = self._find_view(key)
        if view is None:
            return
        mask = bool(self.controller.mask)
        self._detail_sig = self._detail_signature(view, mask)
        self.detail.set_view(view, mask)

    def _on_detail_closed(self) -> None:
        self._selected_key = None
        self._detail_sig = None
        for row in self._rows.values():
            row.set_selected(False)

    def _on_row_context_menu(self, key, pos) -> None:
        view = self._find_view(key)
        if view is None:
            return
        show_connection_context_menu(
            self,
            self.controller,
            view,
            self.controller.mask,
            self.toast,
            pos,
            on_changed=self._on_block_changed,
        )

    def _on_block_changed(self) -> None:
        if self._selected_key is not None:
            view = self._find_view(self._selected_key)
            if view is not None:
                self._detail_sig = None
                self._update_detail(view)

    # -- rendering ---------------------------------------------------------

    def _update_stats(self, snap, mask: bool) -> None:
        if snap is None:
            values = {
                "iface": "—",
                "rx": "—",
                "tx": "—",
                "snapshot": "LOADING",
            }
            subs = {
                "iface": "waiting for first sample",
                "rx": "RX total —",
                "tx": "TX total —",
                "snapshot": "OpenSnitch: checking…",
            }
        else:
            ifaces = ", ".join(str(i) for i in (getattr(snap, "ifaces", []) or [])) or "?"
            host = str(getattr(snap, "hostname", "") or "?")
            host_text = "host hidden" if mask else f"host {host}"
            try:
                stamp = time.strftime(
                    "%H:%M:%S", time.localtime(float(getattr(snap, "timestamp", 0) or 0))
                )
            except (OSError, OverflowError, ValueError, TypeError):
                stamp = "—"
            state = "PAUSED" if self._paused else "LIVE"
            pending = int(getattr(snap, "pending_lookups", 0) or 0)
            osn = str(getattr(snap, "osn_status", "") or "Unknown")
            sub_snap = f"OpenSnitch: {osn}"
            if pending:
                sub_snap += f" · whois {pending} pending"
            if mask:
                sub_snap += " · mask on"
            values = {
                "iface": ifaces,
                "rx": netcommon.fmt_rate(float(getattr(snap, "rx_bps", 0.0) or 0.0)),
                "tx": netcommon.fmt_rate(float(getattr(snap, "tx_bps", 0.0) or 0.0)),
                "snapshot": f"{state} · {stamp}",
            }
            subs = {
                "iface": host_text,
                "rx": f"RX total {netcommon.fmt_bytes(int(getattr(snap, 'rx_total', 0) or 0))}",
                "tx": f"TX total {netcommon.fmt_bytes(int(getattr(snap, 'tx_total', 0) or 0))}",
                "snapshot": sub_snap,
            }
        for key in ("iface", "rx", "tx", "snapshot"):
            self._set_label(
                self._stat_values[key],
                values[key],
                values[key] + (" — " + subs[key] if subs.get(key) else ""),
            )
            self._set_label(self._stat_subs[key], subs.get(key, ""))

    def _sync_section(self, section_key: str, views: list, mask: bool) -> None:
        rows_layout = self._section_rows_layouts[section_key]
        desired = [view.key for view in views]
        desired_set = set(desired)
        for row_key in list(self._section_row_keys.get(section_key, [])):
            if row_key not in desired_set:
                row = self._rows.pop(row_key, None)
                if row is not None:
                    rows_layout.removeWidget(row)
                    row.setParent(None)
                    row.deleteLater()
        for index, view in enumerate(views):
            row = self._rows.get(view.key)
            if row is None:
                row = NetworkRow(
                    view,
                    mask=mask,
                    selected=(view.key == self._selected_key),
                )
                row.clicked.connect(self._on_row_clicked)
                row.context_requested.connect(self._on_row_context_menu)
                self._rows[view.key] = row
                rows_layout.insertWidget(index, row)
            else:
                row.update_view(view, mask)
                row.set_selected(view.key == self._selected_key)
                current_index = rows_layout.indexOf(row)
                if current_index != index:
                    rows_layout.removeWidget(row)
                    rows_layout.insertWidget(index, row)
        self._section_row_keys[section_key] = desired

        count = len(views)
        base_title = dict(self.SECTIONS).get(section_key, section_key.upper())
        self._set_label(
            self._section_titles[section_key], f"{base_title} ({count})"
        )
        if section_key == "inbound":
            listening = sum(1 for v in views if v.is_listening)
            established = count - listening
            meta = f"{listening} listening · {established} established"
        elif section_key == "outbound":
            meta = f"{count} outbound connection{'s' if count != 1 else ''}"
        else:
            meta = f"{count} UDP / other socket{'s' if count != 1 else ''}"
        self._set_label(self._section_meta[section_key], meta)
        empty = self._section_empty[section_key]
        want_empty = count == 0
        if empty.isHidden() == want_empty:
            empty.setVisible(want_empty)

    def _update_detail(self, view: ConnectionView) -> None:
        mask = bool(self.controller.mask)
        sig = self._detail_signature(view, mask)
        if sig != self._detail_sig or self.detail.view is None:
            self._detail_sig = sig
            self.detail.set_view(view, mask)
        else:
            self.detail.update_live(view, mask)

    def _update_view(self) -> None:
        snap = self._snapshot
        mask = bool(self.controller.mask)
        self._update_stats(snap, mask)
        all_views = list(getattr(snap, "connections", []) or []) if snap is not None else []
        counts = {"all": len(all_views), "inbound": 0, "outbound": 0, "other": 0}
        for view in all_views:
            counts[self._section_for_view(view)] += 1
        labels = {"all": "All", "inbound": "Inbound", "outbound": "Outbound", "other": "UDP / other"}
        for key, btn in self._filter_buttons.items():
            label = f"{labels[key]} ({counts[key]})"
            if btn.text() != label:
                btn.setText(label)
            if btn.isChecked() != (key == self._filter):
                btn.setChecked(key == self._filter)

        sections = {key: [] for key, _ in self.SECTIONS}
        for view in all_views:
            if not _match_search(self._view_haystack(view, mask), self._search):
                continue
            sections[self._section_for_view(view)].append(view)
        sections["inbound"].sort(
            key=lambda v: (
                0 if v.is_listening else 1,
                (v.app_name or "").lower(),
                v.local_port or 0,
                v.remote_port or 0,
            )
        )
        sections["outbound"].sort(
            key=lambda v: (
                (v.app_name or "").lower(),
                v.remote_host or "",
                v.remote_port or 0,
                v.local_port or 0,
            )
        )
        sections["other"].sort(
            key=lambda v: (
                (v.app_name or "").lower(),
                v.local_host or "",
                v.local_port or 0,
                v.remote_host or "",
                v.remote_port or 0,
            )
        )
        for key, _title in self.SECTIONS:
            frame = self._section_frames[key]
            want_visible = self._filter in ("all", key)
            if frame.isHidden() == want_visible:
                frame.setVisible(want_visible)
            self._sync_section(key, sections[key], mask)

        visible_views = [v for key, _ in self.SECTIONS for v in sections[key]]
        visible_keys = {v.key for v in visible_views}
        if self._selected_key is not None and self._selected_key not in visible_keys:
            self._selected_key = None
            self._detail_sig = None
            self.detail.setVisible(False)
            self.detail.view = None
        if self._selected_key is not None:
            selected = next(
                (v for v in visible_views if v.key == self._selected_key), None
            )
            if selected is not None:
                self._update_detail(selected)
        for row_key, row in self._rows.items():
            row.set_selected(row_key == self._selected_key)

        if self._service_notes_card is not None:
            notes = {}
            if not mask:
                for view in all_views:
                    label = (view.service_label or "").strip() or "Connection"
                    purpose = (view.service_purpose or "").strip()
                    notes.setdefault(label, purpose)
            if notes:
                text = "\n".join(
                    f"{service}: {purpose}" if purpose and purpose != service else service
                    for service, purpose in sorted(
                        notes.items(), key=lambda item: item[0].lower()
                    )
                )
                self._set_label(self._service_notes_label, text)
                if self._service_notes_card.isHidden():
                    self._service_notes_card.setVisible(True)
            else:
                self._set_label(self._service_notes_label, "")
                if not self._service_notes_card.isHidden():
                    self._service_notes_card.setVisible(False)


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
        self._children_by_key: dict = {}
        self._children_sig_by_key: dict = {}
        self._last_apps_sig = None
        self._drawer_sig = None
        self._expanded_apps: set[str] = set()
        self._system_expanded = False
        self._busy_apps: set[str] = set()
        self._build_ui()
        self.controller.snapshot_changed.connect(self._on_snapshot)
        self.controller.pending_changed.connect(self._on_pending)
        self.controller.rules_changed.connect(self._on_rules)
        self.controller.mask_changed.connect(self._on_mask)
        self._rebuild()

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
        header_col = QtWidgets.QVBoxLayout()
        header_col.setSpacing(2)
        title = QtWidgets.QLabel("Apps")
        title.setObjectName("PageTitle")
        header_col.addWidget(title)
        sub = QtWidgets.QLabel(
            "Choose which apps may use the internet. Apps set to “Ask me” wait for your decision."
        )
        sub.setObjectName("MutedLabel")
        sub.setWordWrap(True)
        header_col.addWidget(sub)
        root.addLayout(header_col)
        content = QtWidgets.QHBoxLayout()
        content.setSpacing(10)
        left = QtWidgets.QVBoxLayout()
        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QtWidgets.QWidget()
        self.list_layout = QtWidgets.QVBoxLayout(holder)
        self.list_layout.setContentsMargins(0, 0, 0, 0)
        self.list_layout.setSpacing(4)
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
        self.scroll.verticalScrollBar().setValue(0)
        self._rebuild()

    def _refresh_apps(self, force_render: bool = False) -> None:
        """Reconcile app cards with the current model.

        Frequent events (snapshot speed updates, pending count changes, rules
        changes) update existing cards/expanded child rows in place.  A full
        list rebuild only happens when apps are added/removed/reordered or the
        search/mask changes.
        """
        apps = self._build_apps()
        self._apps_by_id = {a["key"]: a for a in apps}
        sig = self._apps_signature(apps)
        if not force_render and sig == self._last_apps_sig:
            self._refresh_open_drawer()
            return
        if not force_render and self._can_update_apps_in_place(apps):
            self._update_apps_in_place(apps, sig)
        else:
            self._render_apps(apps, sig)

    def _on_snapshot(self, snap: Snapshot) -> None:
        self._snapshot = snap
        # Update cards only when the app set/summary changed; if only live
        # speeds changed, refresh just the open detail drawer. This keeps
        # clicks/focus stable during once-per-second updates.
        self._refresh_apps()

    @staticmethod
    def _app_meta(data: dict) -> tuple:
        return (
            data.get("identifier", ""),
            data.get("name", ""),
            data.get("description", ""),
            data.get("icon_ident", ""),
            tuple(data.get("args") or ()),
        )

    def _can_update_apps_in_place(self, apps: list) -> bool:
        """True when existing cards/child holders can be refreshed in place."""
        if self._last_apps_sig is None:
            return False
        # _render_apps displays normal app cards first and system/background
        # cards last, while _build_apps sorts them together by priority/name.
        # Compare against that rendered order so a system row doesn't force a
        # full rebuild on every snapshot.
        current_keys = [a["key"] for a in apps if a.get("identifier")] + [
            a["key"] for a in apps if not a.get("identifier")
        ]
        if current_keys != list(self._cards.keys()):
            return False
        rendered_meta = getattr(self, "_rendered_app_meta", {})
        for data in apps:
            if rendered_meta.get(data["key"]) != self._app_meta(data):
                return False
            has_children = bool(
                data.get("live")
                or data.get("rules")
                or data.get("pending_count")
            )
            if has_children != (data["key"] in self._children_by_key):
                return False
        return True

    def _update_apps_in_place(self, apps: list, sig: tuple) -> None:
        old_sig_by_key = {
            row[0]: row for row in (self._last_apps_sig or ())
        }
        new_sig_by_key = {row[0]: row for row in sig}
        self._last_apps_sig = sig
        for data in apps:
            key = data["key"]
            card = self._cards.get(key)
            if card is None:
                continue
            card.update_data(data)
            if data.get("identifier") in self._busy_apps:
                card.set_busy(True)
            if key in self._expanded_apps and key in self._children_by_key:
                if (
                    old_sig_by_key.get(key) != new_sig_by_key.get(key)
                    or self._children_sig_by_key.get(key)
                    != new_sig_by_key.get(key)
                ):
                    self._refresh_app_children(data, new_sig_by_key.get(key))
        self._refresh_open_drawer()

    def _apps_signature(self, apps: list) -> tuple:
        mask = self.controller.mask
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
                tuple(
                    (
                        v.key,
                        display_destination(v, mask),
                        display_service(v, mask),
                        v.direction,
                        v.is_inbound,
                        v.is_listening,
                        v.remote_host if not mask else "",
                        v.remote_port,
                    )
                    for v in a["live"]
                ),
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
                    display_destination(v, self.controller.mask),
                    v.direction,
                )
                for v in data["live"]
            ),
            tuple((r.name, r.enabled, r.action, r.duration) for r in data["rules"]),
        )
        if force or detail_sig != self._drawer_sig:
            self._drawer_sig = detail_sig
            self.drawer.set_app(data, self.controller.mask)
        else:
            # Speeds update every second; refresh only those labels so the
            # drawer doesn't destroy buttons/focus or flicker.
            self.drawer.update_live(data, self.controller.mask)

    def _on_pending(self, _p, _m) -> None:
        self._refresh_apps()

    def _on_rules(self, _r) -> None:
        self._refresh_apps()

    def _on_mask(self, _mask) -> None:
        self._refresh_apps(force_render=True)

    def _build_apps(self) -> list:
        controller = self.controller
        mask = controller.mask
        apps: dict[str, dict] = {}

        def ensure(identifier: str, display_ident: str = "", args=()):
            info = app_info(display_ident or identifier, list(args))
            key = (
                app_identity_key(identifier, list(args), info.name)
                if identifier
                else identifier
            )
            if key not in apps:
                apps[key] = {
                    "key": key,
                    "identifier": identifier,
                    "icon_ident": display_ident or identifier,
                    "args": list(args),
                    "name": info.name,
                    "description": info.description,
                    "rules": [],
                    "live": [],
                    "pending_count": 0,
                }
            return apps[key]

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
                entry["name"] = "Background process"
                entry["description"] = (
                    "System-owned process; shown for information only."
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
                entry["name"] = "Background process"
                entry["description"] = view.app_description or (
                    "System-owned process; shown for information only."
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
        sig_by_key = {row[0]: row for row in sig}
        self._last_apps_sig = sig
        self._rendered_app_meta = {a["key"]: self._app_meta(a) for a in apps}
        scroll_pos = self.scroll.verticalScrollBar().value()
        holder = self.list_layout.parentWidget()
        if holder is not None:
            holder.setUpdatesEnabled(False)
        try:
            clear_layout(self.list_layout)
            self._cards = {}
            self._children_by_key = {}
            self._children_sig_by_key = {}
            if not apps:
                if not self._search:
                    card, _empty = _empty_state_card(
                        "No apps yet.",
                        "Apps appear here as they connect or when permissions exist.",
                        "shield",
                    )
                else:
                    card, _empty = _empty_state_card(
                        "No apps match your search.",
                        "Try a shorter search or clear the search box.",
                        "search",
                    )
                self.list_layout.addWidget(card, 0, Qt.AlignHCenter | Qt.AlignTop)
            else:
                normal_apps = [a for a in apps if a.get("identifier")]
                system_apps = [a for a in apps if not a.get("identifier")]

                def add_app(data, target_layout):
                    key = data["key"]
                    expanded = key in self._expanded_apps
                    card = AppCard(data, expanded=expanded)
                    if data.get("identifier") in self._busy_apps:
                        card.set_busy(True)
                    card.clicked.connect(self._on_app_clicked)
                    card.master_requested.connect(self._on_master_requested)
                    card.expand_toggled.connect(self._on_app_expanded)
                    target_layout.addWidget(card)
                    self._cards[key] = card
                    if data.get("live") or data.get("rules") or data.get("pending_count"):
                        children = self._build_app_children(data)
                        children.setVisible(expanded)
                        target_layout.addWidget(children)
                        self._children_by_key[key] = children
                        self._children_sig_by_key[key] = sig_by_key.get(key)

                for data in normal_apps:
                    add_app(data, self.list_layout)
                if system_apps:
                    section = TreeSectionHeader(
                        "System / background",
                        len(system_apps),
                        expanded=self._system_expanded,
                    )
                    section.toggled.connect(self._on_system_toggled)
                    self.list_layout.addWidget(section)
                    system_holder = QtWidgets.QWidget()
                    system_holder.setObjectName("AppTreeChildren")
                    system_layout = QtWidgets.QVBoxLayout(system_holder)
                    system_layout.setContentsMargins(20, 0, 0, 0)
                    system_layout.setSpacing(4)
                    for data in system_apps:
                        add_app(data, system_layout)
                    system_holder.setVisible(self._system_expanded)
                    self.list_layout.addWidget(system_holder)
            self.list_layout.addStretch(1)
        finally:
            if holder is not None:
                holder.setUpdatesEnabled(True)
        preserve_scroll(self.scroll, scroll_pos)
        self._refresh_open_drawer(force=True)

    def _add_child_row(self, layout, text: str, control=None) -> QtWidgets.QWidget:
        row = QtWidgets.QWidget()
        row.setObjectName("AppChildRow")
        row_layout = QtWidgets.QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)
        row_layout.setSpacing(6)
        label = QtWidgets.QLabel(text)
        label.setObjectName("AppChildLabel" if text.startswith("•") else "MutedLabel")
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        row_layout.addWidget(label, 1)
        if control is not None:
            row_layout.addWidget(control, 0, Qt.AlignVCenter)
        layout.addWidget(row)
        return row

    @staticmethod
    def _connection_like_for_view(view: ConnectionView):
        remote_host = view.remote_host
        if remote_host in ("*", "0.0.0.0", "::", "?"):
            remote_host = ""
        args = view.process_command.split() if view.process_command else []
        return SimpleNamespace(
            process_path=view.app_path,
            process_args=args,
            process_id=view.process_pid or 0,
            dst_host=view.dst_host,
            dst_ip=remote_host,
            dst_port=view.remote_port or 0,
            protocol=view.proto or "",
        )

    def _refresh_app_children(self, data: dict, sig=None) -> None:
        key = data.get("key")
        holder = self._children_by_key.get(key)
        if holder is None:
            return
        self._build_app_children(data, holder=holder)
        self._children_sig_by_key[key] = sig

    def _build_app_children(self, data: dict, holder=None) -> QtWidgets.QWidget:
        mask = self.controller.mask
        if holder is None:
            holder = QtWidgets.QWidget()
            holder.setObjectName("AppTreeChildren")
            layout = QtWidgets.QVBoxLayout(holder)
            layout.setContentsMargins(32, 0, 8, 3)
            layout.setSpacing(1)
        else:
            layout = holder.layout()
            if layout is None:
                layout = QtWidgets.QVBoxLayout(holder)
                layout.setContentsMargins(32, 0, 8, 3)
                layout.setSpacing(1)
        holder.setUpdatesEnabled(False)
        try:
            clear_layout(layout)
            self._populate_app_children(layout, data, mask)
        finally:
            holder.setUpdatesEnabled(True)
        return holder

    def _populate_app_children(self, layout, data: dict, mask: bool) -> None:
        limit = 10
        shown = 0
        total = 0
        live = list(data.get("live") or [])
        rules = list(data.get("rules") or [])
        pending = int(data.get("pending_count") or 0)
        total += len(live) + len(rules) + (1 if pending else 0)

        for view in live:
            if shown >= limit:
                break
            label, kind = self.controller.permission_status(view)
            dest = display_destination(view, mask)
            service = display_service(view, mask)
            text = f"• {dest} · {service} — {label}"
            control = None
            if view.app_path and not view.is_inbound and not view.is_listening:
                matched_rule, matched_action = permission_for_connection(
                    self.controller.rules, view.fields
                )
                connection_specific_block = bool(
                    kind == "blocked"
                    and matched_rule is not None
                    and matched_action == ACTION_DENY
                    and app_identifier_for_rule(matched_rule) == view.app_path
                    and rule_has_dest_constraint(matched_rule)
                )
                control = QtWidgets.QCheckBox("Block")
                control.setChecked(kind == "blocked")
                if kind == "blocked" and not connection_specific_block:
                    control.setEnabled(False)
                    if matched_rule is not None and not app_identifier_for_rule(matched_rule):
                        control.setToolTip(
                            "Blocked by a global server or Linux port block. "
                            "Change it in Settings → Block major servers or "
                            "Linux services & ports."
                        )
                    else:
                        control.setToolTip(
                            "Blocked by an app-wide or imported permission. "
                            "Change it on the app row or in Permissions."
                        )
                else:
                    control.setToolTip(
                        "Tick to block this app's connection to this destination; "
                        "untick to remove the connection block"
                    )
                    control.toggled.connect(
                        lambda checked, v=view, c=control: self._on_connection_block_toggled(
                            v, checked, c
                        )
                    )
            self._add_child_row(layout, text, control)
            shown += 1

        if pending and shown < limit:
            self._add_child_row(
                layout,
                f"• {pending} request" + ("s" if pending != 1 else "")
                + " waiting for your decision",
            )
            shown += 1

        for rule in rules:
            if shown >= limit:
                break
            control = QtWidgets.QCheckBox("On")
            control.setChecked(bool(rule.enabled))
            control.setToolTip(
                "Turn this permission on or off (" + action_label(rule.action).lower() + ")"
            )
            control.toggled.connect(
                lambda checked, r=rule, c=control: self._on_child_permission_toggled(
                    r, checked, c
                )
            )
            self._add_child_row(
                layout, f"• {masked_rule_sentence(rule, mask)}", control
            )
            shown += 1

        if total > limit:
            self._add_child_row(
                layout,
                f"• … and {total - limit} more (open the app for details)",
            )

    def _on_child_permission_toggled(self, rule, enabled: bool, check) -> None:
        check.setEnabled(False)

        def done(res):
            self._rebuild()
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't update permission: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
            else:
                verb = "enabled" if enabled else "turned off"
                _toast_message(self.toast, f"Permission {verb}", None, 3000)

        self.controller.toggle_rule_async(rule, bool(enabled), done)

    def _on_connection_block_toggled(self, view: ConnectionView, checked: bool, check) -> None:
        check.setEnabled(False)
        app_name = view.app_name or "App"
        dest_text = display_destination(view, self.controller.mask)
        if checked:
            conn_like = self._connection_like_for_view(view)
            scope = (
                SCOPE_ENDPOINT
                if conn_like.dst_ip
                else (SCOPE_HOST if conn_like.dst_host else SCOPE_APP)
            )

            def done(res):
                self._rebuild()
                if not res.ok:
                    _toast_message(
                        self.toast,
                        f"Couldn't block connection: {res.error or 'unknown error'}",
                        None,
                        7000,
                    )
                    return
                rule = res.rule
                undo = None
                if rule is not None:
                    rule_name = rule.name

                    def undo():
                        def restored(res2):
                            _toast_message(
                                self.toast,
                                "Connection block removed"
                                if res2.ok
                                else f"Couldn't undo: {res2.error or 'unknown error'}",
                                None,
                                4000 if res2.ok else 7000,
                            )

                        self.controller.delete_rule_async(rule_name, restored)

                _toast_message(
                    self.toast, f"Blocked {app_name} → {dest_text}", undo, 10000
                )

            self.controller.add_rule_from_connection_async(
                conn_like, "deny", DURATION_ALWAYS, scope=scope, callback=done
            )
            return

        rule, action = permission_for_connection(self.controller.rules, view.fields)
        if rule is None or action != ACTION_DENY:
            self._rebuild()
            return
        ident = app_identifier_for_rule(rule)
        if not ident:
            _toast_message(
                self.toast,
                "This connection is blocked by a global server or Linux port block; change it in Settings → Block major servers or Linux services & ports.",
                None,
                7000,
            )
            self._rebuild()
            return
        if not rule_has_dest_constraint(rule):
            _toast_message(
                self.toast,
                "This connection is blocked by an app-wide permission; change it on the app row or in Permissions.",
                None,
                7000,
            )
            self._rebuild()
            return

        def done_delete(res):
            self._rebuild()
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't unblock connection: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
                return
            rule_copy = clone(rule)

            def undo():
                def restored(res2):
                    _toast_message(
                        self.toast,
                        "Block restored" if res2.ok else f"Couldn't undo: {res2.error or 'unknown error'}",
                        None,
                        4000 if res2.ok else 7000,
                    )

                self.controller.restore_rule_async(rule_copy, restored)

            _toast_message(
                self.toast, f"Unblocked {app_name} → {dest_text}", undo, 10000
            )

        self.controller.delete_rule_async(rule.name, done_delete)

    def _on_app_expanded(self, key: str) -> None:
        if key in self._expanded_apps:
            self._expanded_apps.remove(key)
        else:
            self._expanded_apps.add(key)
        self._rebuild()

    def _on_system_toggled(self, expanded: bool) -> None:
        self._system_expanded = bool(expanded)
        self._rebuild()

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
        if identifier in self._busy_apps:
            return
        self._busy_apps.add(identifier)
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
            self._busy_apps.discard(identifier)
            self._rebuild()
            if not res.ok:
                _toast_message(
                    self.toast,
                    f"Couldn't update Internet access: {res.error or 'unknown error'}",
                    None,
                    7000,
                )
                return
            # Prefer the controller's lock-protected snapshot; the local one
            # may be stale if rules arrived/changed while the request ran.
            result_previous = getattr(res, "previous_rules", None)
            if result_previous is not None:
                previous_rules = [clone(r) for r in result_previous]
            if state == "allowed":
                msg = f"Allowed {app_name} to use the internet"
            elif state == "blocked":
                msg = f"Blocked {app_name} from using the internet"
            else:
                msg = f"{app_name} will ask when it connects"
            undo = None
            if previous_rules:
                def undo():
                    self._restore_rules_sequentially(previous_rules, 0, delete_new=res.rule if state != "waiting" else None)
            elif state != "waiting" and res.rule is not None:
                rule_name = res.rule.name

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

    def _restore_rules_sequentially(self, rules: list, index: int, delete_new=None) -> None:
        if index == 0 and delete_new is not None:
            # A brand-new master rule was created (no prior app rules); undo
            # removes it before restoring the snapshot.
            new_name = str(getattr(delete_new, "name", "") or "")
            if new_name and all(r.name != new_name for r in rules):
                def deleted(res):
                    if res.ok:
                        self._restore_rules_sequentially(rules, 0)
                    else:
                        _toast_message(
                            self.toast,
                            f"Couldn't undo: {res.error or 'unknown error'}",
                            None,
                            7000,
                        )

                self.controller.delete_rule_async(new_name, deleted)
                return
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
        self._last_render_sig = None
        self._build_ui()
        self.controller.rules_changed.connect(self._rebuild)
        self.controller.mask_changed.connect(self._rebuild)
        self._rebuild()

    def _build_ui(self) -> None:
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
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
        self.list_layout.setSpacing(6)
        self.scroll.setWidget(holder)
        root.addWidget(self.scroll, 1)

    def set_search(self, text: str) -> None:
        self._search = (text or "").strip()
        self.scroll.verticalScrollBar().setValue(0)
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
        mask = bool(self.controller.mask)
        sig = (mask, self._search, tuple(serialize(r) for r in rules))
        if sig == self._last_render_sig:
            return
        self._last_render_sig = sig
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
        holder = self.list_layout.parentWidget()
        if holder is not None:
            holder.setUpdatesEnabled(False)
        clear_layout(self.list_layout)
        if not rules:
            card, _empty = _empty_state_card(
                "No permissions yet.",
                "When you allow or block an app on Activity, it appears here.",
                "shield",
            )
            self.list_layout.addWidget(card, 0, Qt.AlignHCenter | Qt.AlignTop)
        elif not filtered:
            card, _empty = _empty_state_card(
                "No permissions match your search.",
                "Try a shorter search or clear the search box.",
                "search",
            )
            self.list_layout.addWidget(card, 0, Qt.AlignHCenter | Qt.AlignTop)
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
        if holder is not None:
            holder.setUpdatesEnabled(True)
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
    theme_changed = pyqtSignal(str)

    def __init__(self, controller, toast: callable = None, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.toast = toast
        self.service_checks: dict = {}
        self._service_tiles: dict = {}
        self._theme_tiles: dict = {}
        self._build_ui()
        self.controller.status_changed.connect(self._update_status)
        self.controller.rules_changed.connect(self._on_rules_changed)
        if hasattr(self.controller, "auto_state_changed"):
            self.controller.auto_state_changed.connect(self._on_auto_state_changed)
        if hasattr(self.controller, "mask_changed"):
            self.controller.mask_changed.connect(self._on_auto_mask_changed)
        self._update_status(self.controller.status)
        self._sync_service_checks()
        self._sync_theme_tiles()
        self._sync_auto_ui()

    def _section_card(self, title: str) -> tuple:
        card = QtWidgets.QFrame()
        card.setObjectName("Card")
        layout = QtWidgets.QVBoxLayout(card)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(6)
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
        subtitle = QtWidgets.QLabel(
            "Appearance, protection status, automatic decisions, blocklists and welcome guide."
        )
        subtitle.setObjectName("MutedLabel")
        subtitle.setWordWrap(True)
        outer.addWidget(subtitle)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        holder = QtWidgets.QWidget()
        layout = QtWidgets.QVBoxLayout(holder)
        layout.setContentsMargins(0, 0, 4, 0)
        layout.setSpacing(8)
        scroll.setWidget(holder)
        outer.addWidget(scroll, 1)

        # Appearance card
        card, cl = self._section_card("Appearance")
        theme_note = QtWidgets.QLabel(
            "Choose a look for Gatekeeper. Themes change colors and typography "
            "only — waiting decisions always stay red, and permissions never change."
        )
        theme_note.setObjectName("MutedLabel")
        theme_note.setWordWrap(True)
        cl.addWidget(theme_note)
        theme_grid = QtWidgets.QGridLayout()
        theme_grid.setHorizontalSpacing(10)
        theme_grid.setVerticalSpacing(9)
        self._theme_group = QtWidgets.QButtonGroup(self)
        self._theme_group.setExclusive(True)
        for idx, info in enumerate(theme.available_themes()):
            tile = ThemeTile(info)
            tile.clicked.connect(
                lambda _checked=False, tid=info["id"]: self._on_theme_selected(tid)
            )
            self._theme_group.addButton(tile)
            theme_grid.addWidget(tile, idx // 2, idx % 2)
            self._theme_tiles[info["id"]] = tile
        theme_grid.setColumnStretch(0, 1)
        theme_grid.setColumnStretch(1, 1)
        cl.addLayout(theme_grid)
        layout.addWidget(card)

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

        # Automatic decisions card
        card, cl = self._section_card("Automatic decisions")
        auto_note = QtWidgets.QLabel(
            "Optional. When enabled, Gatekeeper answers only the safe classes "
            "you choose with a one-time Allow — never a saved rule and never a "
            "timer. Existing Block permissions always win, and every automatic "
            "allow is listed below."
        )
        auto_note.setObjectName("MutedLabel")
        auto_note.setWordWrap(True)
        cl.addWidget(auto_note)
        self.auto_enabled_check = QtWidgets.QCheckBox(
            "Auto-allow safe connections"
        )
        self.auto_enabled_check.setToolTip(
            "Off by default. Qualifying requests are allowed once automatically "
            "and recorded in the visible log below. Everything else still waits "
            "for you; there is no timer and no default decision."
        )
        self.auto_enabled_check.toggled.connect(self._on_auto_enabled_toggled)
        cl.addWidget(self.auto_enabled_check)
        auto_children = QtWidgets.QWidget()
        child_layout = QtWidgets.QVBoxLayout(auto_children)
        child_layout.setContentsMargins(22, 0, 0, 0)
        child_layout.setSpacing(4)
        self.auto_loopback_check = QtWidgets.QCheckBox(
            "Loopback connections (this computer only — 127.0.0.1 / ::1)"
        )
        self.auto_loopback_check.setToolTip(
            "Allow connections whose destination is authoritatively loopback "
            "(127.0.0.0/8, ::1, or an IPv4-mapped loopback address). The traffic "
            "never leaves this machine."
        )
        self.auto_loopback_check.toggled.connect(
            lambda checked: self._on_auto_child_toggled(
                "allow_loopback", checked
            )
        )
        child_layout.addWidget(self.auto_loopback_check)
        self.auto_standard_check = QtWidgets.QCheckBox(
            "Standard system processes (DNS, time sync, network setup, updates)"
        )
        self.auto_standard_check.setToolTip(
            "Curated OS network processes only — for example systemd-resolved, "
            "systemd-timesyncd, NetworkManager, dhcpcd, chronyd, avahi-daemon, "
            "cupsd or package managers. The executable must be in a standard "
            "system directory, owned by root and not group/other-writable. "
            "Browsers and regular apps are never included."
        )
        self.auto_standard_check.toggled.connect(
            lambda checked: self._on_auto_child_toggled(
                "allow_standard_processes", checked
            )
        )
        child_layout.addWidget(self.auto_standard_check)
        self.auto_learn_check = QtWidgets.QCheckBox(
            "Learn from my Allow once choices (same app + exact destination)"
        )
        self.auto_learn_check.setToolTip(
            "When you click Allow once for a request, remember that exact app, "
            "host/address, port and protocol. Future matching requests are "
            "allowed once automatically. Learned entries are listed below and "
            "can be forgotten at any time."
        )
        self.auto_learn_check.toggled.connect(
            lambda checked: self._on_auto_child_toggled("learn", checked)
        )
        child_layout.addWidget(self.auto_learn_check)
        cl.addWidget(auto_children)
        self.auto_summary = QtWidgets.QLabel("")
        self.auto_summary.setObjectName("MutedLabel")
        self.auto_summary.setWordWrap(True)
        self.auto_summary.setTextInteractionFlags(Qt.TextSelectableByMouse)
        cl.addWidget(self.auto_summary)
        auto_btn_row = QtWidgets.QHBoxLayout()
        self.auto_clear_log_btn = QtWidgets.QPushButton("Clear auto log")
        self.auto_clear_log_btn.setObjectName("GhostButton")
        self.auto_clear_log_btn.setAutoDefault(False)
        self.auto_clear_log_btn.clicked.connect(self._on_clear_auto_log)
        auto_btn_row.addWidget(self.auto_clear_log_btn)
        self.auto_forget_btn = QtWidgets.QPushButton("Forget learned")
        self.auto_forget_btn.setObjectName("GhostButton")
        self.auto_forget_btn.setAutoDefault(False)
        self.auto_forget_btn.clicked.connect(self._on_forget_learned)
        auto_btn_row.addWidget(self.auto_forget_btn)
        auto_btn_row.addStretch(1)
        cl.addLayout(auto_btn_row)
        layout.addWidget(card)

        # Block major servers card
        card, cl = self._section_card("Block major servers")
        block_note = QtWidgets.QLabel(
            "One click blocks a service for every app, including browsers and "
            "background traffic. Each tick creates one visible Block permission "
            "you can review or remove in Permissions."
        )
        block_note.setObjectName("MutedLabel")
        block_note.setWordWrap(True)
        cl.addWidget(block_note)
        grid = QtWidgets.QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        for idx, service in enumerate(MAJOR_SERVICES):
            tile = PresetTile(
                service.name,
                service.note,
                f"{service.note}\nBlocks: {', '.join(service.domains)}",
            )
            tile.check.toggled.connect(
                lambda checked, key=service.key: self._on_service_toggled(key, checked)
            )
            grid.addWidget(tile, idx // 2, idx % 2)
            self.service_checks[service.key] = tile.check
            self._service_tiles[service.key] = tile
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        cl.addLayout(grid)
        layout.addWidget(card)

        # Linux service ports card
        card, cl = self._section_card("Block Linux services & ports")
        port_note = QtWidgets.QLabel(
            "Block outgoing connections to common Linux and LAN service ports "
            "for every app — printing, local discovery, file sharing and remote "
            "access. Incoming connections are not controlled by Gatekeeper."
        )
        port_note.setObjectName("MutedLabel")
        port_note.setWordWrap(True)
        cl.addWidget(port_note)
        port_grid = QtWidgets.QGridLayout()
        port_grid.setHorizontalSpacing(10)
        port_grid.setVerticalSpacing(8)
        for idx, service in enumerate(LINUX_SERVICES):
            ports_text = ports_label(service.ports)
            hint = f"{ports_text[:1].upper()}{ports_text[1:]} · {service.note}"
            tooltip = (
                f"{service.note}\n"
                f"Blocks outgoing traffic to {ports_text} for every app.\n"
                "Incoming connections are not blocked here."
            )
            tile = PresetTile(service.name, hint, tooltip)
            tile.check.toggled.connect(
                lambda checked, key=service.key: self._on_service_toggled(key, checked)
            )
            port_grid.addWidget(tile, idx // 2, idx % 2)
            self.service_checks[service.key] = tile.check
            self._service_tiles[service.key] = tile
        port_grid.setColumnStretch(0, 1)
        port_grid.setColumnStretch(1, 1)
        cl.addLayout(port_grid)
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

    # -- appearance --------------------------------------------------------

    def _current_theme(self) -> str:
        try:
            value = self.controller.settings.value("ui/theme", "auto")
        except Exception:
            value = "auto"
        return theme.normalize_theme(value)

    def _sync_theme_tiles(self) -> None:
        current = self._current_theme()
        for tid, tile in self._theme_tiles.items():
            tile.blockSignals(True)
            tile.setChecked(tid == current)
            tile.blockSignals(False)

    def set_theme(self, theme_id: str) -> None:
        """Select a theme tile without emitting the change signal."""
        normalized = theme.normalize_theme(theme_id)
        for tid, tile in self._theme_tiles.items():
            tile.blockSignals(True)
            tile.setChecked(tid == normalized)
            tile.blockSignals(False)

    def _on_theme_selected(self, theme_id: str) -> None:
        theme_id = theme.normalize_theme(theme_id)
        tile = self._theme_tiles.get(theme_id)
        if tile is not None and not tile.isChecked():
            tile.setChecked(True)
        try:
            self.controller.settings.setValue("ui/theme", theme_id)
            self.controller.settings.sync()
        except Exception:
            pass
        self.theme_changed.emit(theme_id)
        if self.toast:
            _toast_message(
                self.toast, f"Theme: {theme.theme_name(theme_id)}", None, 3000
            )

    # -- automatic decisions ----------------------------------------------

    def _auto_state(self) -> dict:
        fn = getattr(self.controller, "auto_state", None)
        if callable(fn):
            try:
                state = fn()
                return state if isinstance(state, dict) else {}
            except Exception:
                pass
        return {}

    def _sync_auto_ui(self, state=None) -> None:
        auto_enabled = getattr(self, "auto_enabled_check", None)
        if auto_enabled is None:
            return
        if not isinstance(state, dict) or not state:
            state = self._auto_state()
        config = state.get("config")
        if config is None:
            config = getattr(self.controller, "auto_config", None)
        if config is None:
            return
        decisions = list(state.get("decisions") or [])
        learned = list(state.get("learned") or [])
        enabled = bool(getattr(config, "enabled", False))
        checks = (
            (self.auto_enabled_check, enabled),
            (self.auto_loopback_check, bool(getattr(config, "allow_loopback", True))),
            (
                self.auto_standard_check,
                bool(getattr(config, "allow_standard_processes", True)),
            ),
            (self.auto_learn_check, bool(getattr(config, "learn", False))),
        )
        for check, value in checks:
            if check.isChecked() != value:
                check.blockSignals(True)
                check.setChecked(value)
                check.blockSignals(False)
        for check in (
            self.auto_loopback_check,
            self.auto_standard_check,
            self.auto_learn_check,
        ):
            if check.isEnabled() != enabled:
                check.setEnabled(enabled)
        if self.auto_clear_log_btn.isEnabled() != bool(decisions):
            self.auto_clear_log_btn.setEnabled(bool(decisions))
        if self.auto_forget_btn.isEnabled() != bool(learned):
            self.auto_forget_btn.setEnabled(bool(learned))
        forget_label = (
            f"Forget learned ({len(learned)})" if learned else "Forget learned"
        )
        if self.auto_forget_btn.text() != forget_label:
            self.auto_forget_btn.setText(forget_label)
        total = sum(
            max(1, int(getattr(rec, "count", 1) or 1)) for rec in decisions
        )
        lines = [
            f"Auto-allowed {total} connection{'s' if total != 1 else ''} this "
            f"session · {len(learned)} learned allow{'s' if len(learned) != 1 else ''}."
        ]
        mask = bool(getattr(self.controller, "mask", False))
        if decisions:
            parts = []
            for rec in decisions[-3:]:
                conn = getattr(rec, "connection", None)
                try:
                    path = str(getattr(conn, "process_path", "") or "")
                    args = list(getattr(conn, "process_args", []) or [])
                    app_name = app_info(path, args).name if path else "App"
                except Exception:
                    app_name = "App"
                if mask:
                    dest = "Hidden destination"
                else:
                    dest = str(
                        getattr(conn, "dst_host", "")
                        or getattr(conn, "dst_ip", "")
                        or "destination"
                    )
                    try:
                        port = int(getattr(conn, "dst_port", 0) or 0)
                    except (TypeError, ValueError):
                        port = 0
                    if port:
                        dest = f"{dest}:{port}"
                at = float(getattr(rec, "at", 0) or 0)
                when = time.strftime("%H:%M", time.localtime(at)) if at else ""
                reason = str(getattr(rec, "reason", "") or "")
                text = f"{when} {app_name} → {dest}".strip()
                if reason:
                    text += f" — {reason}"
                parts.append(text)
            lines.append("Recent: " + "; ".join(parts))
        if learned:
            shown = []
            for entry in learned[-3:]:
                if mask:
                    dest = "Hidden destination"
                else:
                    dest = str(getattr(entry, "destination", "") or "destination")
                    try:
                        port = int(getattr(entry, "port", 0) or 0)
                    except (TypeError, ValueError):
                        port = 0
                    if port:
                        dest = f"{dest}:{port}"
                label = (
                    str(getattr(entry, "app_label", "") or "").strip()
                    or str(getattr(entry, "app_path", "") or "").strip()
                    or "App"
                )
                shown.append(f"{label} → {dest}")
            more = (
                f" (+{len(learned) - len(shown)} more)"
                if len(learned) > len(shown)
                else ""
            )
            lines.append("Learned: " + "; ".join(shown) + more)
        elif enabled and bool(getattr(config, "learn", False)):
            lines.append(
                "Learning is on — your next Allow once choices will be "
                "remembered here."
            )
        summary_text = "\n".join(lines)
        if self.auto_summary.text() != summary_text:
            self.auto_summary.setText(summary_text)

    def _on_auto_state_changed(self, state=None) -> None:
        self._sync_auto_ui(state)

    def _on_auto_mask_changed(self, _mask: bool) -> None:
        self._sync_auto_ui()

    def _on_auto_enabled_toggled(self, checked: bool) -> None:
        fn = getattr(self.controller, "set_auto_config", None)
        if callable(fn):
            fn(enabled=bool(checked))
        self._sync_auto_ui()
        if self.toast:
            if checked:
                _toast_message(
                    self.toast,
                    "Auto-allow on — only selected safe classes are allowed once and logged",
                    None,
                    5000,
                )
            else:
                _toast_message(
                    self.toast,
                    "Auto-allow off — every new connection waits for you",
                    None,
                    4000,
                )

    def _on_auto_child_toggled(self, field: str, checked: bool) -> None:
        fn = getattr(self.controller, "set_auto_config", None)
        if callable(fn):
            fn(**{field: bool(checked)})
        self._sync_auto_ui()

    def _on_clear_auto_log(self) -> None:
        fn = getattr(self.controller, "clear_auto_decisions", None)
        if callable(fn):
            fn()
        self._sync_auto_ui()
        if self.toast:
            _toast_message(self.toast, "Automatic-decision log cleared", None, 3000)

    def _on_forget_learned(self) -> None:
        fn = getattr(self.controller, "forget_learned", None)
        removed = int(fn() or 0) if callable(fn) else 0
        self._sync_auto_ui()
        if self.toast:
            if removed:
                _toast_message(
                    self.toast,
                    f"Forgot {removed} learned allow{'s' if removed != 1 else ''}",
                    None,
                    3500,
                )
            else:
                _toast_message(self.toast, "No learned allows to forget", None, 3000)

    def _update_about(self) -> None:
        from .. import __version__

        connected = bool(self.controller.status.get("connected"))
        version_getter = getattr(self.controller, "daemon_version", None)
        try:
            service_version = (
                str(version_getter() or "").strip() if callable(version_getter) else ""
            )
        except Exception:
            service_version = ""
        if service_version:
            service_text = f"OpenSnitch {service_version}"
        else:
            service_text = "OpenSnitch connected" if connected else "not connected"
        self.about_label.setText(
            f"Gatekeeper {__version__} · protection service: {service_text}\n"
            f"Socket: {self.controller.socket_uri}"
        )

    def _on_rules_changed(self, _rules) -> None:
        self._update_status(self.controller.status)
        self._sync_service_checks()

    def _sync_service_checks(self) -> None:
        blocked = self.controller.blocked_service_keys()
        for key, check in getattr(self, "service_checks", {}).items():
            check.blockSignals(True)
            check.setChecked(key in blocked)
            check.blockSignals(False)
            tile = getattr(self, "_service_tiles", {}).get(key)
            if tile is not None:
                tile.sync_checked()

    def _on_service_toggled(self, key: str, checked: bool) -> None:
        service = SERVICE_BY_KEY.get(key)
        if service is None:
            return
        check = self.service_checks.get(key)
        if check is not None:
            check.setEnabled(False)

        def done(res):
            if check is not None:
                check.setEnabled(True)
            self._sync_service_checks()
            if not res.ok:
                if self.toast:
                    _toast_message(
                        self.toast,
                        f"Couldn't update {service.name}: {res.error or 'unknown error'}",
                        None,
                        7000,
                    )
                return
            if checked:
                msg = f"Blocked {service.name} for all apps"
                rule = res.rule
                undo = None
                if getattr(res, "changed", True) is False:
                    msg = f"{service.name} is already blocked"
                    rule = None
                if rule is not None:
                    if getattr(res, "previous_rule", None) is not None:
                        previous = clone(res.previous_rule)

                        def undo():
                            def restored(res2):
                                self._sync_service_checks()
                                if self.toast:
                                    _toast_message(
                                        self.toast,
                                        "Previous block state restored"
                                        if res2.ok
                                        else f"Couldn't undo: {res2.error or 'unknown error'}",
                                        None,
                                        4000 if res2.ok else 7000,
                                    )

                            self.controller.restore_rule_async(previous, restored)
                    else:
                        rule_name = rule.name

                        def undo():
                            def restored(res2):
                                self._sync_service_checks()
                                if self.toast:
                                    _toast_message(
                                        self.toast,
                                        "Block removed" if res2.ok else f"Couldn't undo: {res2.error or 'unknown error'}",
                                        None,
                                        4000 if res2.ok else 7000,
                                    )

                            self.controller.delete_rule_async(rule_name, restored)
            else:
                msg = f"Unblocked {service.name}"
                deleted_rules = getattr(res, "deleted_rules", None) or []
                if not deleted_rules and res.rule is not None:
                    deleted_rules = [res.rule]
                restore_list = [clone(r) for r in deleted_rules if r is not None]
                undo = None
                if restore_list:
                    def undo():
                        self._restore_service_rules_sequentially(restore_list, 0)
            if self.toast:
                _toast_message(self.toast, msg, undo, 10000)

        self.controller.set_service_block_async(key, bool(checked), done)

    def _restore_service_rules_sequentially(self, rules: list, index: int) -> None:
        if index >= len(rules):
            self._sync_service_checks()
            if self.toast:
                _toast_message(self.toast, "Block restored", None, 4000)
            return

        def restored(res2):
            if not res2.ok:
                self._sync_service_checks()
                if self.toast:
                    _toast_message(
                        self.toast,
                        f"Couldn't undo: {res2.error or 'unknown error'}",
                        None,
                        7000,
                    )
                return
            self._restore_service_rules_sequentially(rules, index + 1)

        self.controller.restore_rule_async(rules[index], restored)

    def _update_status(self, status: dict) -> None:
        connected = bool(status.get("connected"))
        fw = bool(status.get("firewall_running"))
        protected = connected and fw
        self._toggle_on = protected
        if protected:
            self.status_pill.setText("Protection is on")
            self.status_pill.setObjectName("StatusPillOn")
            self.toggle_btn.setText("Bypass Gatekeeper (allow everything)")
            self.status_body.setText(
                "OpenSnitch is checking outgoing connections and apps will wait for your answer."
            )
        elif connected:
            self.status_pill.setText("Bypassed — not checking")
            self.status_pill.setObjectName("StatusPillWarn")
            self.toggle_btn.setText("Restore protection")
            self.status_body.setText(
                "Gatekeeper is bypassed — OpenSnitch is connected but interception is paused. "
                "Apps are not being checked or blocked right now."
            )
        else:
            self.status_pill.setText("Protection is off")
            self.status_pill.setObjectName("StatusPillOff")
            self.toggle_btn.setText("Restore protection")
            self.status_body.setText(
                "Gatekeeper is not connected to OpenSnitch's protection service "
                "(opensnitchd). Apps are not being checked right now. Gatekeeper will "
                "never claim protection is on while disconnected."
            )
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)
        name = str(status.get("name") or "").strip()
        node_version = str(status.get("version") or "").strip()
        daemon_version = self.controller.daemon_version()
        bits = [
            f"Connected: {'yes' if connected else 'no'}",
            f"Firewall running: {'yes' if fw else 'no'}",
            f"OpenSnitch daemon version: {daemon_version or 'not reported'}",
            f"Node: {(name or 'unknown')} {node_version}".strip(),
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
