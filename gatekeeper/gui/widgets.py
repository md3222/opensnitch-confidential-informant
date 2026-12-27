"""Reusable widgets for Gatekeeper's consumer-first UI."""

from __future__ import annotations

import time
from typing import Callable, Sequence

from PyQt5 import QtCore, QtGui, QtWidgets
from PyQt5.QtCore import Qt, pyqtSignal

from .. import netcommon
from ..proto_bridge import (
    ACTION_ALLOW,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_UNTIL_RESTART,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_NETWORK,
    OPERAND_DEST_PORT,
    OPERAND_PROCESS_COMMAND,
    OPERAND_PROCESS_ID,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    OPERAND_USER_ID,
    RULE_TYPE_LIST,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    clone,
    ui_pb2,
)
from ..rules import (
    DESTINATION_OPERANDS,
    SCOPE_APP,
    SCOPE_DOMAIN,
    SCOPE_ENDPOINT,
    SCOPE_HOST,
    action_label,
    app_identifier_for_rule,
    base_domain,
    describe_scope,
    duration_group,
    duration_label,
    flatten_operators,
    friendly_app_name,
    is_remote_access_identifier,
    normalize_domain,
    rule_has_dest_constraint,
    rule_sentence,
    _human_port_operator,
)
from . import favicons, icons, theme
from .appinfo import app_icon, app_info
from .netwatch_model import (
    ConnectionView,
    DestinationInfo,
    display_destination,
    display_endpoint,
    display_ptr,
    display_service,
    display_whois,
    country_name,
)

# ---------------------------------------------------------------------------
# Formatting / masking helpers
# ---------------------------------------------------------------------------


def format_elapsed(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 2:
        return "just now"
    if seconds < 60:
        return f"{int(seconds)}s ago"
    minutes, secs = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s ago"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m ago"


def _advanced_operand_hidden(operand: str) -> bool:
    return operand in DESTINATION_OPERANDS or operand == OPERAND_PROCESS_COMMAND


def format_rule_created(value) -> str:
    """Format a daemon-supplied int64 timestamp without trusting its range."""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(value or 0)))
    except (OSError, OverflowError, ValueError, TypeError):
        return "Unknown"


def format_last_seen(view: ConnectionView, now: float | None = None) -> str:
    now = time.time() if now is None else now
    delta = max(0.0, now - view.last_seen)
    if delta < 2.5:
        return "last seen just now"
    return f"last seen {format_elapsed(delta)}"


def masked_rule_sentence(rule, mask: bool) -> str:
    if not mask:
        return rule_sentence(rule)
    ident = app_identifier_for_rule(rule)
    is_global = not ident
    app = "All apps" if is_global else friendly_app_name(ident)
    has_dest = rule_has_dest_constraint(rule)
    if rule.action == ACTION_ALLOW:
        verb = "can reach a hidden destination" if has_dest else "can use the internet"
    else:
        blocked = "are blocked" if is_global else "is blocked"
        verb = (
            f"{blocked} from reaching a hidden destination"
            if has_dest
            else f"{blocked} from using the internet"
        )
    return f"{app} {verb} — {duration_label(rule.duration)}"


def _host_operator(rule):
    for op in flatten_operators(rule.operator):
        if op.operand == OPERAND_DEST_HOST:
            return op
    return None


def _sampled_rule_scope_label(rule, mask: bool) -> str:
    """Short plain-language scope label for a rule row."""
    if not rule_has_dest_constraint(rule):
        return "Whole app"
    ops = flatten_operators(rule.operator)
    host = next((op for op in ops if op.operand == OPERAND_DEST_HOST), None)
    ip = next((op for op in ops if op.operand == OPERAND_DEST_IP), None)
    port = next((op for op in ops if op.operand == OPERAND_DEST_PORT), None)
    listed = next(
        (
            op
            for op in ops
            if op.operand
            in ("lists.domains", "lists.domains_regexp", "lists.ips", "lists.nets")
        ),
        None,
    )
    if host is not None:
        if mask:
            return "Hidden site"
        if host.type == RULE_TYPE_REGEXP:
            return "Site + subdomains"
        return f"Only {host.data}"
    if listed is not None:
        return "Hidden site" if mask else "Listed destinations"
    if ip is not None:
        if mask:
            return "Hidden site"
        return f"Address {ip.data}" + (f":{port.data}" if port is not None else "")
    if port is not None:
        if mask:
            return "Hidden destination"
        label = _human_port_operator(port)
        return label[:1].upper() + label[1:]
    return "Hidden destination" if mask else "Limited scope"


def _technical_details_for_proto(connection, controller, mask: bool) -> list[tuple[str, str]]:
    resolver = controller.resolver
    dst_ip = str(getattr(connection, "dst_ip", "") or "")
    dst_host = str(getattr(connection, "dst_host", "") or "")
    dst_port = int(getattr(connection, "dst_port", 0) or 0)
    protocol = str(getattr(connection, "protocol", "") or "")
    # Never trigger WHOIS/PTR lookups (which also populate on-disk caches)
    # while the privacy mask is on.
    info = resolver.lookup(dst_ip) if dst_ip and not mask else None
    if info is None:
        info = DestinationInfo(
            host="" if mask else dst_host,
            category="name",
            category_label="" if mask else dst_host,
            plain="" if mask else dst_host,
        )
    kind, label, purpose = netcommon.port_service(protocol.lower(), str(dst_port))
    proc_path = str(getattr(connection, "process_path", "") or "")
    proc_args = list(getattr(connection, "process_args", []) or [])
    local_ep = f"{getattr(connection, 'src_ip', '') or '?'}:{getattr(connection, 'src_port', 0) or 0}"
    remote_ep = f"{dst_host + ' ' if dst_host else ''}{dst_ip or '?'}:{dst_port}"
    return [
        ("App", friendly_app_name(proc_path) if proc_path else "Background process"),
        ("Process path", proc_path or "Not available"),
        ("Command", "Hidden details" if mask else (" ".join(proc_args) or "Not available")),
        ("Process ID", str(getattr(connection, "process_id", 0) or "Unknown")),
        ("User", f"uid {getattr(connection, 'user_id', '')}"),
        ("Direction", "Sending (outbound)"),
        ("Protocol", protocol.upper() or "Unknown"),
        ("Local endpoint", local_ep if not mask else "Hidden destination"),
        ("Remote endpoint", remote_ep if not mask else "Hidden destination"),
        ("Website / host name", display_ptr(info, mask) if dst_ip else (dst_host if not mask else "Hidden destination")),
        ("Owner / location", display_whois(info, mask)),
        ("ASN", (info.asn or "Not available") if not mask else "Hidden destination"),
        ("Connection purpose", "Hidden details" if mask else f"{label} — {purpose}"),
    ]


def _technical_details_for_view(view: ConnectionView, mask: bool) -> list[tuple[str, str]]:
    direction = view.direction
    if view.is_inbound and not direction.startswith("Info only"):
        direction = direction + " (info only)"
    return [
        ("App", view.app_name),
        ("Process path", view.app_path or "Not visible (owned by another user)"),
        ("Command", "Hidden details" if mask else (view.process_command or "Not available")),
        ("Process ID", str(view.process_pid or "Unknown")),
        ("User", view.process_user or "Unknown"),
        ("Direction", direction),
        ("Live speed", (
            f"{connection_speed_texts(view)[0]}  {connection_speed_texts(view)[1]}"
            if view.has_traffic_counters
            else "Not available for this connection type"
        )),
        ("Transferred", (
            f"Sent {netcommon.fmt_bytes(view.tx_total)} · Received {netcommon.fmt_bytes(view.rx_total)}"
            if view.has_traffic_counters
            else "Not available"
        )),
        ("Protocol / state", f"{view.proto.upper()} {view.state}"),
        ("Local endpoint", display_endpoint(view.local_host, view.local_port, mask)),
        ("Remote endpoint", display_endpoint(view.remote_host, view.remote_port, mask)),
        ("Website / host name", display_ptr(view.destination, mask)),
        ("Owner / location", display_whois(view.destination, mask)),
        ("ASN", (view.destination.asn or "Not available") if not mask else "Hidden destination"),
        ("Connection purpose", display_service(view, mask)),
    ]


def _scope_choices_for_proto(connection, mask: bool) -> list[tuple[str, str]]:
    dst_host = normalize_domain(str(getattr(connection, "dst_host", "") or ""))
    dst_ip = str(getattr(connection, "dst_ip", "") or "")
    dst_port = int(getattr(connection, "dst_port", 0) or 0)
    protocol = str(getattr(connection, "protocol", "") or "").lower()
    choices = [("Whole app", SCOPE_APP)]
    if dst_host:
        choices.append(("Only this exact site", SCOPE_HOST))
        choices.append(("This site + subdomains", SCOPE_DOMAIN))
    if dst_ip or dst_port:
        choices.append(("Only this address + port", SCOPE_ENDPOINT))
    return choices


def _scope_choices_for_view(view: ConnectionView, mask: bool) -> list[tuple[str, str]]:
    choices = [("Whole app", SCOPE_APP)]
    host = view.dst_host
    if host:
        choices.append(("Only this exact site", SCOPE_HOST))
        choices.append(("This site + subdomains", SCOPE_DOMAIN))
    if view.remote_host and view.remote_host not in ("*", "0.0.0.0", "::", "?"):
        choices.append(("Only this address + port", SCOPE_ENDPOINT))
    return choices


def _scope_detail_for_proto(scope: str, connection, mask: bool) -> str:
    app_path = str(getattr(connection, "process_path", "") or "")
    app_name = friendly_app_name(app_path) if app_path else "this app"
    dst_host = normalize_domain(str(getattr(connection, "dst_host", "") or ""))
    dst_ip = str(getattr(connection, "dst_ip", "") or "")
    dst_port = int(getattr(connection, "dst_port", 0) or 0)
    protocol = str(getattr(connection, "protocol", "") or "").upper()
    if scope == SCOPE_APP:
        return f"Any internet connection from {app_name}."
    if scope == SCOPE_HOST:
        if mask:
            return "Only this exact hidden site (subdomains are not included)."
        return f"Only {dst_host or 'this site'} — subdomains are not included."
    if scope == SCOPE_DOMAIN:
        if mask:
            return "The hidden site's domain and all of its subdomains."
        domain = base_domain(dst_host)
        return f"{domain} and all subdomains (*.{domain})."
    if scope == SCOPE_ENDPOINT:
        if mask:
            return "Only this hidden address and port."
        text = f"Only {dst_ip or 'this destination'}"
        if dst_port:
            text += f" port {dst_port}"
        if protocol and protocol not in ("ANY",):
            text += f" ({protocol})"
        return text + "."
    return ""


def _scope_detail_for_view(scope: str, view: ConnectionView, mask: bool) -> str:
    if scope == SCOPE_APP:
        return f"Any internet connection from {view.app_name}."
    if scope == SCOPE_HOST:
        if mask:
            return "Only this exact hidden site (subdomains are not included)."
        return f"Only {view.dst_host or 'this site'} — subdomains are not included."
    if scope == SCOPE_DOMAIN:
        if mask:
            return "The hidden site's domain and all of its subdomains."
        domain = base_domain(view.dst_host)
        return f"{domain} and all subdomains (*.{domain})."
    if scope == SCOPE_ENDPOINT:
        if mask:
            return "Only this hidden address and port."
        text = f"Only {view.remote_host or 'this destination'}"
        if view.remote_port:
            text += f" port {view.remote_port}"
        if view.proto:
            text += f" ({view.proto.upper()})"
        return text + "."
    return ""


def clear_layout(layout) -> None:
    while layout is not None and layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.setParent(None)
            widget.deleteLater()
        else:
            child = item.layout()
            if child is not None:
                clear_layout(child)


def preserve_scroll(scroll_area, value: int) -> None:
    """Restore a QScrollArea's vertical position after rebuilding contents.

    Layout/scrollbar ranges update asynchronously after widgets are replaced
    (and after deleteLater events are processed), so retry at a few short
    intervals to keep the user's place in long lists.
    """
    try:
        target = max(0, int(value))
    except (TypeError, ValueError):
        return
    if scroll_area is None:
        return
    bar = scroll_area.verticalScrollBar()

    def restore() -> None:
        try:
            holder = scroll_area.widget()
            if holder is not None:
                layout = holder.layout()
                if layout is not None:
                    layout.activate()
            bar.setValue(min(target, max(0, bar.maximum())))
        except Exception:
            pass

    QtCore.QTimer.singleShot(0, restore)
    QtCore.QTimer.singleShot(35, restore)
    QtCore.QTimer.singleShot(120, restore)


def connection_speed_texts(view: ConnectionView) -> tuple[str, str, str]:
    """Return (up text, down text, tooltip) for a connection's live speeds."""
    if not view.has_traffic_counters:
        return (
            "↑ —",
            "↓ —",
            "Live speed is not available for this connection type (for example listening or UDP sockets).",
        )
    up = f"↑ {netcommon.fmt_rate(view.tx_bps)}"
    down = f"↓ {netcommon.fmt_rate(view.rx_bps)}"
    tooltip = (
        f"Live speed for this connection: up {netcommon.fmt_rate(view.tx_bps)}, "
        f"down {netcommon.fmt_rate(view.rx_bps)}"
    )
    return up, down, tooltip


class FlowLayout(QtWidgets.QLayout):
    """Left-to-right layout that wraps children to new rows as needed."""

    def __init__(self, parent=None, hspacing: int = 6, vspacing: int = 6):
        super().__init__(parent)
        self._items = []
        self._hspacing = hspacing
        self._vspacing = vspacing
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, item):
        self._items.append(item)

    def count(self):
        return len(self._items)

    def itemAt(self, index):
        if 0 <= index < len(self._items):
            return self._items[index]
        return None

    def takeAt(self, index):
        if 0 <= index < len(self._items):
            return self._items.pop(index)
        return None

    def expandingDirections(self):
        return Qt.Orientations(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, width):
        return self._do_layout(QtCore.QRect(0, 0, width, 0), True)

    def setGeometry(self, rect):
        super().setGeometry(rect)
        self._do_layout(rect, False)

    def sizeHint(self):
        return self.minimumSize()

    def minimumSize(self):
        size = QtCore.QSize()
        for item in self._items:
            size = size.expandedTo(item.minimumSize())
        margins = self.contentsMargins()
        size += QtCore.QSize(margins.left() + margins.right(), margins.top() + margins.bottom())
        return size

    def _do_layout(self, rect, test_only):
        margins = self.contentsMargins()
        effective = rect.adjusted(margins.left(), margins.top(), -margins.right(), -margins.bottom())
        x = effective.x()
        y = effective.y()
        line_height = 0
        for item in self._items:
            hint = item.sizeHint()
            next_x = x + hint.width() + self._hspacing
            if next_x - self._hspacing > effective.right() and line_height > 0:
                x = effective.x()
                y = y + line_height + self._vspacing
                next_x = x + hint.width() + self._hspacing
                line_height = 0
            if not test_only:
                item.setGeometry(QtCore.QRect(QtCore.QPoint(x, y), hint))
            x = next_x
            line_height = max(line_height, hint.height())
        return y + line_height - rect.y() + margins.bottom()


class ElidedLabel(QtWidgets.QLabel):
    """Single-line label that elides with an ellipsis instead of forcing width."""

    def __init__(self, text: str = "", parent=None):
        super().__init__(parent)
        self._full_text = text or ""
        self.setSizePolicy(QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred)
        self.setMinimumWidth(0)
        self.setToolTip(self._full_text)

    def full_text(self) -> str:
        return self._full_text

    def set_full_text(self, text: str) -> None:
        text = text or ""
        self._full_text = text
        if self.text() != text:
            self.setText(text)
        self.setToolTip(text)
        self.update()

    def sizeHint(self):
        hint = super().sizeHint()
        return QtCore.QSize(min(hint.width(), 120), hint.height())

    def minimumSizeHint(self):
        hint = super().minimumSizeHint()
        return QtCore.QSize(0, hint.height())

    def paintEvent(self, event) -> None:
        painter = QtGui.QPainter(self)
        try:
            color = self.palette().color(self.foregroundRole())
            painter.setPen(color)
            painter.setFont(self.font())
            rect = self.contentsRect()
            elided = self.fontMetrics().elidedText(
                self._full_text, Qt.ElideRight, max(0, rect.width())
            )
            painter.drawText(rect, int(self.alignment()), elided)
        finally:
            painter.end()


_BADGE_OBJECT_NAMES = {
    "allowed": "BadgeAllowed",
    "blocked": "BadgeBlocked",
    "waiting": "BadgeWaiting",
    "neutral": "BadgeNeutral",
}


def _badge_object_name(kind: str) -> str:
    return _BADGE_OBJECT_NAMES.get(kind, "BadgeNeutral")


def _update_badge(label: QtWidgets.QLabel, text: str, kind: str) -> None:
    if label.text() != text:
        label.setText(text)
    obj = _badge_object_name(kind)
    if label.objectName() != obj:
        label.setObjectName(obj)
        try:
            label.style().unpolish(label)
            label.style().polish(label)
        except Exception:
            pass


def make_badge(text: str, kind: str = "neutral") -> QtWidgets.QLabel:
    label = QtWidgets.QLabel(text)
    label.setObjectName(_badge_object_name(kind))
    label.setAlignment(Qt.AlignCenter)
    return label


# ---------------------------------------------------------------------------
# Toast
# ---------------------------------------------------------------------------


class ToastBar(QtWidgets.QFrame):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("Toast")
        self.setVisible(False)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 10, 6)
        layout.setSpacing(8)
        self.label = QtWidgets.QLabel("")
        self.label.setWordWrap(True)
        layout.addWidget(self.label, 1)
        self.undo_button = QtWidgets.QPushButton("Undo")
        self.undo_button.setObjectName("SecondaryButton")
        self.undo_button.setVisible(False)
        self.undo_button.clicked.connect(self._on_undo)
        layout.addWidget(self.undo_button)
        self.close_button = QtWidgets.QToolButton()
        self.close_button.setText("✕")
        self.close_button.setToolTip("Close")
        self.close_button.setAutoRaise(True)
        self.close_button.clicked.connect(self.hide)
        layout.addWidget(self.close_button)
        self._undo_callback: Callable[[], None] | None = None
        self._timer = QtCore.QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def show_message(
        self,
        text: str,
        undo_callback: Callable[[], None] | None = None,
        duration_ms: int = 10000,
        undo_label: str = "Undo",
    ) -> None:
        self.label.setText(text)
        self._undo_callback = undo_callback
        self.undo_button.setText(undo_label)
        self.undo_button.setVisible(undo_callback is not None)
        self.setVisible(True)
        self._timer.start(max(1000, int(duration_ms)))

    def _on_undo(self) -> None:
        callback = self._undo_callback
        self._undo_callback = None
        self.undo_button.setVisible(False)
        if callback is not None:
            try:
                callback()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Pending prompt widgets
# ---------------------------------------------------------------------------


class PendingBanner(QtWidgets.QFrame):
    clicked = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("PendingBanner")
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Click to open the Allow / Block decision")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(8)
        icon_label = QtWidgets.QLabel()
        icon_label.setPixmap(icons.exclamation_pixmap(34))
        layout.addWidget(icon_label)
        text_layout = QtWidgets.QVBoxLayout()
        text_layout.setSpacing(2)
        self.title = QtWidgets.QLabel("")
        self.title.setObjectName("PendingBannerTitle")
        self.title.setWordWrap(True)
        self.subtitle = QtWidgets.QLabel(
            "Connections are paused until you answer. The app may not work until you choose."
        )
        self.subtitle.setWordWrap(True)
        self.subtitle.setObjectName("PendingBannerSubtitle")
        text_layout.addWidget(self.title)
        text_layout.addWidget(self.subtitle)
        layout.addLayout(text_layout, 1)

    def set_summary(self, decisions: int, apps: int, frozen: int) -> None:
        if apps <= 1 and decisions <= 1:
            title = "1 app is waiting for your answer"
        elif apps <= 1:
            title = f"1 app has {decisions} decisions waiting"
        else:
            title = f"{apps} apps are waiting for your answer"
        if frozen > decisions:
            title += f" ({frozen} paused connections)"
        if self.title.text() != title:
            self.title.setText(title)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class PendingCard(QtWidgets.QFrame):
    decided = pyqtSignal(list, str, str, str)
    park_toggled = pyqtSignal(tuple)
    activated = pyqtSignal()

    def __init__(
        self,
        controller,
        group,
        collapsed: bool = False,
        mask: bool = False,
        parent=None,
    ):
        super().__init__(parent)
        self.controller = controller
        self.group = group
        self.collapsed = bool(collapsed)
        self.mask = bool(mask)
        self.setObjectName("PendingCard")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Click anywhere on this alert to bring up Allow / Block")
        self._build()
        # Text labels should not swallow the click; buttons and combos keep
        # their own mouse handling.
        for label in self.findChildren(QtWidgets.QLabel):
            label.setAttribute(Qt.WA_TransparentForMouseEvents, True)

    # -- helpers -----------------------------------------------------------

    @property
    def connection(self):
        return self.group.representative.connection

    @property
    def _tokens(self) -> list:
        return list(self.group.tokens)

    def _app_details(self):
        conn = self.connection
        path = str(getattr(conn, "process_path", "") or "")
        args = list(getattr(conn, "process_args", []) or [])
        if not path and args:
            path = args[0]
        info = app_info(path, args) if path else app_info("", [])
        return path, args, info

    def _destination_text(self) -> str:
        if self.mask:
            return "Hidden destination"
        try:
            return self.controller.resolver.describe_connection(self.connection, False)
        except Exception:
            return str(getattr(self.connection, "dst_host", "") or getattr(self.connection, "dst_ip", "") or "Unknown destination")

    def _service_text(self) -> str:
        if self.mask:
            return "Hidden details"
        conn = self.connection
        proto = str(getattr(conn, "protocol", "") or "").lower()
        port = str(getattr(conn, "dst_port", 0) or "")
        _kind, label, purpose = netcommon.port_service(proto, port)
        return f"{label} — {purpose}" if purpose else label

    def _on_scope_changed(self, _index: int) -> None:
        if not hasattr(self, "_scope_detail"):
            return
        scope = self._scope_combo.currentData() or SCOPE_APP
        self._scope_detail.setText(
            _scope_detail_for_proto(scope, self.connection, self.mask)
        )

    def update_elapsed(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        if hasattr(self, "_waiting_label"):
            since = time.strftime("%H:%M:%S", time.localtime(self.group.created))
            text = f"Waiting since {since} · {format_elapsed(now - self.group.created)}"
            if self._waiting_label.text() != text:
                self._waiting_label.setText(text)
        if hasattr(self, "_dest_label") and self._dest_label is not None:
            text = f"To: {self._destination_text()}"
            if self._dest_label.text() != text:
                self._dest_label.setText(text)

    def _title_text(self) -> str:
        if self.collapsed:
            return f"{self._app_name} — parked, still waiting"
        if self.group.count > 1:
            return f"{self._app_name} has tried {self.group.count} times — still waiting"
        return f"{self._app_name} wants to connect"

    def update_group(self, group) -> None:
        """Refresh a pending card in place when retries/tokens change."""
        if group is None:
            return
        self.group = group
        title = self._title_text()
        if getattr(self, "_title_label", None) is not None:
            if self._title_label.text() != title:
                self._title_label.setText(title)
        self.update_elapsed()

    def _build(self) -> None:
        path, args, info = self._app_details()
        app_name = info.name if path else "An app"
        self._app_name = app_name
        conn = self.connection
        dest = self._destination_text()
        service = self._service_text()
        remote_tool = is_remote_access_identifier(path)
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(12, 10, 12, 10)
        outer.setSpacing(6)

        header = QtWidgets.QHBoxLayout()
        header.setSpacing(10)
        alert_icon = QtWidgets.QLabel()
        alert_icon.setPixmap(icons.exclamation_pixmap(26))
        header.addWidget(alert_icon, 0, Qt.AlignTop)
        app_icon_label = QtWidgets.QLabel()
        app_icon_label.setPixmap(
            favicons.app_badge_pixmap(
                app_icon(path, args, 34),
                size=34,
                mask=self.mask,
                badge=favicons.destination_pixmap_for_connection(
                    conn, self.controller, 19, self.mask
                ),
            )
        )
        header.addWidget(app_icon_label, 0, Qt.AlignTop)
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(2)
        title = QtWidgets.QLabel(self._title_text())
        title.setObjectName("PendingTitle")
        title.setWordWrap(True)
        self._title_label = title
        text_col.addWidget(title)
        dest_label = QtWidgets.QLabel(f"To: {dest}")
        dest_label.setObjectName("PendingDestination")
        dest_label.setWordWrap(True)
        self._dest_label = dest_label
        text_col.addWidget(dest_label)
        service_label = QtWidgets.QLabel(service)
        service_label.setObjectName("MutedLabel")
        service_label.setWordWrap(True)
        text_col.addWidget(service_label)
        meta_row = QtWidgets.QHBoxLayout()
        self._waiting_label = QtWidgets.QLabel("")
        self._waiting_label.setObjectName("MutedLabel")
        self._waiting_label.setWordWrap(True)
        meta_row.addWidget(self._waiting_label, 1)
        if remote_tool:
            warn = make_badge("Remote access tool — choose carefully", "blocked")
            warn.setToolTip(
                "This app can provide remote access to this computer or tether "
                "connectivity. Gatekeeper will never approve it automatically."
            )
            meta_row.addWidget(warn)
        text_col.addLayout(meta_row)
        header.addLayout(text_col, 1)
        outer.addLayout(header)
        self.update_elapsed()

        if self.collapsed:
            row = QtWidgets.QHBoxLayout()
            row.addStretch(1)
            show_btn = QtWidgets.QPushButton("Show decision")
            show_btn.setObjectName("SecondaryButton")
            show_btn.setAutoDefault(False)
            show_btn.clicked.connect(lambda: self.park_toggled.emit(self.group.group_key))
            row.addWidget(show_btn)
            outer.addLayout(row)
            return

        # Options (scope + block duration)
        self._options_widget = QtWidgets.QWidget()
        options_layout = QtWidgets.QVBoxLayout(self._options_widget)
        options_layout.setContentsMargins(0, 0, 0, 0)
        options_layout.setSpacing(6)
        scope_row = QtWidgets.QHBoxLayout()
        scope_label = QtWidgets.QLabel("Applies to:")
        scope_label.setObjectName("MutedLabel")
        scope_row.addWidget(scope_label)
        self._scope_combo = QtWidgets.QComboBox()
        self._scope_combo.setSizeAdjustPolicy(
            QtWidgets.QComboBox.AdjustToMinimumContentsLengthWithIcon
        )
        self._scope_combo.setMinimumContentsLength(10)
        self._scope_combo.setSizePolicy(
            QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Fixed
        )
        self._scope_choices = _scope_choices_for_proto(conn, self.mask)
        for label, scope in self._scope_choices:
            self._scope_combo.addItem(label, scope)
        scope_row.addWidget(self._scope_combo, 1)
        options_layout.addLayout(scope_row)
        self._scope_detail = QtWidgets.QLabel("")
        self._scope_detail.setObjectName("MutedLabel")
        self._scope_detail.setWordWrap(True)
        self._scope_detail.setText(
            _scope_detail_for_proto(SCOPE_APP, conn, self.mask)
        )
        self._scope_combo.currentIndexChanged.connect(self._on_scope_changed)
        options_layout.addWidget(self._scope_detail)
        block_row = QtWidgets.QHBoxLayout()
        block_label = QtWidgets.QLabel("Block for:")
        block_label.setObjectName("MutedLabel")
        block_row.addWidget(block_label)
        self._block_duration_combo = QtWidgets.QComboBox()
        self._block_duration_combo.addItem("Always (undoable)", DURATION_ALWAYS)
        self._block_duration_combo.addItem("While app is open", DURATION_UNTIL_RESTART)
        block_row.addWidget(self._block_duration_combo, 1)
        options_layout.addLayout(block_row)
        self._options_widget.setVisible(False)
        outer.addWidget(self._options_widget)

        # Action buttons (wrap on narrow windows)
        button_holder = QtWidgets.QWidget()
        button_row = FlowLayout(button_holder, 8, 6)
        allow_once = QtWidgets.QPushButton("Allow once")
        allow_once.setObjectName("PrimaryButton")
        allow_once.setToolTip("Let this connection through one time")
        always_allow = QtWidgets.QPushButton("Always allow")
        always_allow.setObjectName("SecondaryButton")
        always_allow.setToolTip("Remember this permission until you remove it")
        block = QtWidgets.QPushButton("Block")
        block.setObjectName("DangerButton")
        block.setToolTip("Block this app; you can undo or remove this permission later")
        decide_later = QtWidgets.QPushButton("Decide later")
        decide_later.setObjectName("GhostButton")
        decide_later.setToolTip("Park this request; it stays waiting and no decision is made")
        for btn in (allow_once, always_allow, block, decide_later):
            btn.setAutoDefault(False)
            btn.setDefault(False)
            btn.setFocusPolicy(Qt.TabFocus)
            btn.setMinimumHeight(32)
            btn.setMinimumWidth(0)
        button_row.addWidget(allow_once)
        button_row.addWidget(always_allow)
        button_row.addWidget(block)
        outer.addWidget(button_holder)

        def current_scope() -> str:
            data = self._scope_combo.currentData()
            return data or SCOPE_APP

        allow_once.clicked.connect(
            lambda: self.decided.emit(self._tokens, "allow", DURATION_ONCE, current_scope())
        )
        always_allow.clicked.connect(
            lambda: self.decided.emit(self._tokens, "allow", DURATION_ALWAYS, current_scope())
        )
        block.clicked.connect(
            lambda: self.decided.emit(
                self._tokens,
                "deny",
                self._block_duration_combo.currentData() or DURATION_ALWAYS,
                current_scope(),
            )
        )
        decide_later.clicked.connect(lambda: self.park_toggled.emit(self.group.group_key))

        # Keyboard shortcuts only while focus is inside this card, to avoid
        # accidental global decisions.
        self.setFocusPolicy(Qt.StrongFocus)
        shortcuts = [
            ("A", allow_once.click),
            ("Shift+A", always_allow.click),
            ("B", block.click),
        ]
        for sequence, handler in shortcuts:
            sc = QtWidgets.QShortcut(QtGui.QKeySequence(sequence), self)
            sc.setContext(Qt.WidgetWithChildrenShortcut)
            sc.activated.connect(handler)

        # Secondary row: Decide later / More choices / What is this? (wraps)
        secondary_holder = QtWidgets.QWidget()
        secondary = FlowLayout(secondary_holder, 6, 4)
        more_btn = QtWidgets.QToolButton()
        more_btn.setText("More choices")
        more_btn.setCheckable(True)
        more_btn.setAutoRaise(True)
        more_btn.setToolTip("Choose a narrower permission or session-only block")
        whats_btn = QtWidgets.QPushButton("What is this?")
        whats_btn.setObjectName("LinkButton")
        whats_btn.setCheckable(True)
        whats_btn.setAutoDefault(False)
        secondary.addWidget(decide_later)
        secondary.addWidget(more_btn)
        secondary.addWidget(whats_btn)
        outer.addWidget(secondary_holder)

        more_btn.toggled.connect(self._options_widget.setVisible)
        self._details_widget = QtWidgets.QWidget()
        details_layout = QtWidgets.QVBoxLayout(self._details_widget)
        details_layout.setContentsMargins(0, 4, 0, 0)
        details_layout.setSpacing(2)
        for label, value in _technical_details_for_proto(conn, self.controller, self.mask):
            row = QtWidgets.QHBoxLayout()
            row.setSpacing(6)
            lbl = QtWidgets.QLabel(f"{label}:")
            lbl.setObjectName("MutedLabel")
            lbl.setMinimumWidth(120)
            lbl.setMaximumWidth(145)
            lbl.setWordWrap(True)
            val = QtWidgets.QLabel(value)
            val.setWordWrap(True)
            val.setMinimumWidth(0)
            val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            row.addWidget(lbl, 0, Qt.AlignTop)
            row.addWidget(val, 1)
            details_layout.addLayout(row)
        explanation = QtWidgets.QLabel(
            "Allow once lets just this connection through. Always allow remembers "
            "a permission you can remove in Permissions. Block stops this app and "
            "can be undone for 10 seconds after you choose."
        )
        explanation.setObjectName("InfoBox")
        explanation.setWordWrap(True)
        details_layout.addSpacing(4)
        details_layout.addWidget(explanation)
        self._details_widget.setVisible(False)
        outer.addWidget(self._details_widget)
        whats_btn.toggled.connect(self._details_widget.setVisible)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.activated.emit()
        super().mousePressEvent(event)


class PendingDecisionDialog(QtWidgets.QDialog):
    """Compact modal Allow / Block prompt opened by clicking an alert."""

    decided = pyqtSignal(list, str, str, str)

    def __init__(self, controller, group, mask: bool = False, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.group = group
        self.mask = bool(mask)
        self._busy = False
        self.setObjectName("DecisionDialog")
        self.setWindowTitle("Allow or block this connection?")
        self.setModal(True)
        self.setMinimumWidth(560)
        conn = group.representative.connection
        path = str(getattr(conn, "process_path", "") or "")
        args = list(getattr(conn, "process_args", []) or [])
        if not path and args:
            path = args[0]
        info = app_info(path, args) if path else app_info("", [])
        app_name = info.name if path else "Background process"

        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(8)

        header = QtWidgets.QHBoxLayout()
        header.setSpacing(10)
        alert_icon = QtWidgets.QLabel()
        alert_icon.setPixmap(icons.exclamation_pixmap(28))
        header.addWidget(alert_icon, 0, Qt.AlignTop)
        app_icon_label = QtWidgets.QLabel()
        app_icon_label.setPixmap(
            favicons.app_badge_pixmap(
                app_icon(path, args, 40),
                size=40,
                mask=self.mask,
                badge=favicons.destination_pixmap_for_connection(
                    conn, controller, 22, self.mask
                ),
            )
        )
        header.addWidget(app_icon_label, 0, Qt.AlignTop)
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(2)
        self._app_name = app_name
        title = QtWidgets.QLabel(self._title_text(group.count))
        title.setObjectName("DecisionTitle")
        title.setWordWrap(True)
        self._title_label = title
        text_col.addWidget(title)
        subtitle = QtWidgets.QLabel("A connection is paused until you choose.")
        subtitle.setObjectName("MutedLabel")
        subtitle.setWordWrap(True)
        text_col.addWidget(subtitle)
        header.addLayout(text_col, 1)
        outer.addLayout(header)

        summary = QtWidgets.QFrame()
        summary.setObjectName("DecisionSummary")
        summary_layout = QtWidgets.QVBoxLayout(summary)
        summary_layout.setContentsMargins(10, 8, 10, 8)
        summary_layout.setSpacing(3)
        if self.mask:
            dest_text = "Hidden destination"
        else:
            try:
                dest_text = controller.resolver.describe_connection(conn, False)
            except Exception:
                dest_text = (
                    str(getattr(conn, "dst_host", "") or "")
                    or str(getattr(conn, "dst_ip", "") or "")
                    or "Unknown destination"
                )
        dest = QtWidgets.QLabel(f"To: {dest_text}")
        dest.setObjectName("DecisionDestination")
        dest.setWordWrap(True)
        dest.setTextInteractionFlags(Qt.TextSelectableByMouse)
        dest_row = QtWidgets.QHBoxLayout()
        dest_row.setSpacing(8)
        dest_icon = QtWidgets.QLabel()
        dest_icon.setPixmap(
            favicons.destination_pixmap_for_connection(
                conn, controller, 24, self.mask
            )
        )
        dest_icon.setFixedSize(24, 24)
        dest_row.addWidget(dest_icon, 0, Qt.AlignTop)
        dest_row.addWidget(dest, 1)
        summary_layout.addLayout(dest_row)
        proto = str(getattr(conn, "protocol", "") or "").lower()
        port = str(getattr(conn, "dst_port", 0) or "")
        _kind, label, purpose = netcommon.port_service(proto, port)
        service_text = "Hidden details" if self.mask else (f"{label} — {purpose}" if purpose else label)
        service = QtWidgets.QLabel(service_text)
        service.setObjectName("MutedLabel")
        service.setWordWrap(True)
        summary_layout.addWidget(service)
        waiting = QtWidgets.QLabel(self._waiting_text(group.created))
        waiting.setObjectName("MutedLabel")
        waiting.setWordWrap(True)
        self._waiting_label = waiting
        summary_layout.addWidget(waiting)
        outer.addWidget(summary)

        choices = _scope_choices_for_proto(conn, self.mask)
        scope_label = QtWidgets.QLabel("Applies to")
        scope_label.setObjectName("MutedLabel")
        scope_label.setWordWrap(False)
        outer.addWidget(scope_label)
        scope_row = QtWidgets.QHBoxLayout()
        scope_row.setSpacing(8)
        self._scope_combo = QtWidgets.QComboBox()
        self._scope_combo.setSizeAdjustPolicy(
            QtWidgets.QComboBox.AdjustToMinimumContentsLengthWithIcon
        )
        self._scope_combo.setMinimumContentsLength(10)
        self._scope_combo.setSizePolicy(
            QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
        )
        for choice_label, scope in choices:
            self._scope_combo.addItem(choice_label, scope)
        scope_row.addWidget(self._scope_combo, 1)
        outer.addLayout(scope_row)
        self._scope_detail = QtWidgets.QLabel(
            _scope_detail_for_proto(SCOPE_APP, conn, self.mask)
        )
        self._scope_detail.setObjectName("MutedLabel")
        self._scope_detail.setWordWrap(True)
        outer.addWidget(self._scope_detail)
        self._scope_combo.currentIndexChanged.connect(self._on_scope_changed)

        button_row = QtWidgets.QHBoxLayout()
        button_row.setSpacing(8)
        self._allow_once = QtWidgets.QPushButton("Allow once")
        self._allow_once.setObjectName("PrimaryButton")
        self._allow_once.setToolTip("Let this connection through one time")
        self._always_allow = QtWidgets.QPushButton("Always allow")
        self._always_allow.setObjectName("SecondaryButton")
        self._always_allow.setToolTip("Remember this permission until you remove it")
        self._block = QtWidgets.QPushButton("Block")
        self._block.setObjectName("DangerButton")
        self._block.setToolTip("Block this app; you can undo or remove this permission later")
        self._buttons = [self._allow_once, self._always_allow, self._block]
        for btn in self._buttons:
            btn.setAutoDefault(False)
            btn.setDefault(False)
            btn.setMinimumHeight(40)
            btn.setSizePolicy(
                QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
            )
        button_row.addWidget(self._allow_once)
        button_row.addWidget(self._always_allow)
        button_row.addWidget(self._block)
        outer.addLayout(button_row)

        bottom = QtWidgets.QHBoxLayout()
        note = QtWidgets.QLabel("Nothing is decided until you choose.")
        note.setObjectName("MutedLabel")
        note.setWordWrap(True)
        bottom.addWidget(note, 1)
        later = QtWidgets.QPushButton("Keep waiting")
        later.setObjectName("GhostButton")
        later.setAutoDefault(False)
        later.setToolTip("Close this alert; the request stays paused and waiting")
        later.clicked.connect(self.reject)
        bottom.addWidget(later)
        outer.addLayout(bottom)

        self._allow_once.clicked.connect(
            lambda: self._choose("allow", DURATION_ONCE)
        )
        self._always_allow.clicked.connect(
            lambda: self._choose("allow", DURATION_ALWAYS)
        )
        self._block.clicked.connect(
            lambda: self._choose("deny", DURATION_ALWAYS)
        )
        self.setMinimumWidth(580)
        self.adjustSize()

    def showEvent(self, event):
        super().showEvent(event)
        QtCore.QTimer.singleShot(0, self._fit_content)

    def _fit_content(self) -> None:
        # Word-wrapped labels need one layout pass at the final width before
        # the dialog height is accurate.
        try:
            layout = self.layout()
            if layout is not None:
                layout.activate()
            self.resize(max(580, self.width()), max(self.height(), self.sizeHint().height()))
        except Exception:
            pass

    def _title_text(self, count: int) -> str:
        if count > 1:
            return f"{self._app_name} has tried {count} times"
        return f"{self._app_name} wants to connect"

    @staticmethod
    def _waiting_text(created) -> str:
        try:
            since = time.strftime("%H:%M:%S", time.localtime(float(created)))
        except (OSError, OverflowError, ValueError, TypeError):
            since = "earlier"
        return f"Waiting since {since} · paused until you answer"

    def set_group(self, group) -> None:
        """Refresh live tokens/count while the dialog stays open.

        A duplicate AskRule can be cancelled while another token with the same
        group_key remains; keeping the old token list made every button click
        fail with 'That request is no longer waiting'.
        """
        if group is None:
            return
        old = self.group
        self.group = group
        if old is None or group.count != getattr(old, "count", None):
            try:
                self._title_label.setText(self._title_text(group.count))
                self._waiting_label.setText(self._waiting_text(group.created))
            except Exception:
                pass
        if not self._busy:
            self._sync_buttons_for_group()

    def _sync_buttons_for_group(self) -> None:
        # Nothing to select: the token list is read from self.group on click.
        # This hook exists so tests can verify the dialog points at the live
        # group after refresh.
        pass

    def _on_scope_changed(self, _index: int) -> None:
        scope = self._scope_combo.currentData() or SCOPE_APP
        conn = self.group.representative.connection
        self._scope_detail.setText(
            _scope_detail_for_proto(scope, conn, self.mask)
        )

    def _choose(self, action: str, duration: str) -> None:
        if self._busy:
            return
        self._busy = True
        for btn in self._buttons:
            btn.setEnabled(False)
        scope = self._scope_combo.currentData() or SCOPE_APP
        self.decided.emit(list(self.group.tokens), action, duration, scope)

    def reset_busy(self) -> None:
        self._busy = False
        for btn in self._buttons:
            btn.setEnabled(True)


class ProtectionBanner(QtWidgets.QFrame):
    restart_requested = pyqtSignal()
    details_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("WarningBox")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(12, 7, 12, 7)
        layout.setSpacing(8)
        title = QtWidgets.QLabel("Protection is off")
        title.setObjectName("DangerLabel")
        layout.addWidget(title)
        self.body = QtWidgets.QLabel(
            "Gatekeeper is not connected to OpenSnitch's protection service. "
            "Apps are not being checked right now."
        )
        self.body.setWordWrap(True)
        layout.addWidget(self.body, 1)
        restart = QtWidgets.QPushButton("Restart protection")
        restart.setObjectName("SecondaryButton")
        restart.setAutoDefault(False)
        restart.clicked.connect(self.restart_requested.emit)
        details = QtWidgets.QPushButton("Details")
        details.setObjectName("GhostButton")
        details.setAutoDefault(False)
        details.clicked.connect(self.details_requested.emit)
        layout.addWidget(restart)
        layout.addWidget(details)

    def set_state(self, connected: bool, firewall_running: bool) -> None:
        if not connected:
            self.body.setText(
                "Gatekeeper is not connected to OpenSnitch's protection service. "
                "Apps are not being checked right now."
            )
        elif not firewall_running:
            self.body.setText(
                "OpenSnitch's protection service is connected, but interception is paused. "
                "Apps are not being checked right now."
            )


# ---------------------------------------------------------------------------
# Connection rows / inspector
# ---------------------------------------------------------------------------


class AppTreeHeader(QtWidgets.QFrame):
    """Collapsible parent row grouping all live connections of one app."""

    toggled = pyqtSignal(str)
    context_requested = pyqtSignal(object, object)

    def __init__(
        self,
        group_key: str,
        views: list,
        statuses: dict,
        expanded: bool,
        mask: bool,
        title: str = "",
        parent=None,
    ):
        super().__init__(parent)
        self.group_key = group_key
        self.views = list(views)
        self.mask = bool(mask)
        self._title = title
        self._expanded = bool(expanded)
        self.setObjectName("AppTreeHeader")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Click to show or hide this app's connections")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(7)
        first = self.views[0]
        chevron = QtWidgets.QLabel("▾" if expanded else "▸")
        chevron.setObjectName("TreeChevron")
        chevron.setFixedWidth(14)
        self._chevron_label = chevron
        layout.addWidget(chevron, 0, Qt.AlignVCenter)
        icon_label = QtWidgets.QLabel()
        icon_label.setPixmap(
            favicons.app_badge_pixmap(
                app_icon(
                    first.app_path or first.app_name,
                    first.process_command.split() if first.process_command else [],
                    28,
                ),
                first,
                28,
                mask,
            )
        )
        layout.addWidget(icon_label, 0, Qt.AlignVCenter)
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(1)
        top = QtWidgets.QHBoxLayout()
        top.setSpacing(6)
        app_label = QtWidgets.QLabel(title or first.app_name)
        app_label.setObjectName("RowTitle")
        self._app_label = app_label
        top.addWidget(app_label)
        active_n = sum(1 for v in self.views if not v.is_listening)
        listening_n = len(self.views) - active_n
        count_bits = []
        if active_n:
            count_bits.append(f"{active_n} active")
        if listening_n:
            count_bits.append(f"{listening_n} listening")
        count_badge = make_badge(" · ".join(count_bits) or "0 active", "neutral")
        self._count_badge = count_badge
        top.addWidget(count_badge)
        counts = {"waiting": 0, "allowed": 0, "blocked": 0, "neutral": 0}
        for view in self.views:
            _label, kind = statuses.get(view.key, ("", "neutral"))
            counts[kind if kind in counts else "neutral"] += 1
        self._counts_snapshot = counts
        self._status_badges = {}
        for kind in ("waiting", "allowed", "blocked"):
            badge = make_badge("", kind)
            badge.setVisible(bool(counts.get(kind)))
            if counts.get(kind):
                badge.setText(f"{counts[kind]} {kind}")
            top.addWidget(badge)
            self._status_badges[kind] = badge
        remote_badge = make_badge("Remote access", "blocked")
        remote_badge.setVisible(any(v.is_remote_access for v in self.views))
        self._remote_badge = remote_badge
        top.addWidget(remote_badge)
        top.addStretch(1)
        text_col.addLayout(top)
        summary = ElidedLabel(self._summary_text(self.views, mask))
        summary.setObjectName("RowSubtitle")
        self.summary_label = summary
        text_col.addWidget(summary)
        layout.addLayout(text_col, 1)
        with_counters = [v for v in self.views if getattr(v, "has_traffic_counters", False)]
        if with_counters:
            up_total = sum(max(0.0, float(v.tx_bps or 0.0)) for v in with_counters)
            down_total = sum(max(0.0, float(v.rx_bps or 0.0)) for v in with_counters)
            up_text = f"↑ {netcommon.fmt_rate(up_total)}"
            down_text = f"↓ {netcommon.fmt_rate(down_total)}"
        else:
            up_text, down_text = "↑ —", "↓ —"
        speed_col = QtWidgets.QVBoxLayout()
        speed_col.setSpacing(1)
        up_label = QtWidgets.QLabel(up_text)
        up_label.setObjectName("RowSpeed")
        up_label.setAlignment(Qt.AlignRight)
        down_label = QtWidgets.QLabel(down_text)
        down_label.setObjectName("RowSpeed")
        down_label.setAlignment(Qt.AlignRight)
        self.up_label = up_label
        self.down_label = down_label
        speed_col.addWidget(up_label)
        speed_col.addWidget(down_label)
        layout.addLayout(speed_col)
        for label in self.findChildren(QtWidgets.QLabel):
            label.setAttribute(Qt.WA_TransparentForMouseEvents, True)

    @staticmethod
    def _summary_text(views, mask: bool) -> str:
        unique_bits = []
        for view in views:
            bit = display_destination(view, mask)
            if bit not in unique_bits:
                unique_bits.append(bit)
        shown = unique_bits[:3]
        if len(unique_bits) > 3:
            shown.append(f"+{len(unique_bits) - 3} more")
        return " · ".join(shown) if shown else "No live destination"

    @staticmethod
    def _speed_texts(views) -> tuple[str, str]:
        with_counters = [v for v in views if getattr(v, "has_traffic_counters", False)]
        if not with_counters:
            return "↑ —", "↓ —"
        up_total = sum(max(0.0, float(v.tx_bps or 0.0)) for v in with_counters)
        down_total = sum(max(0.0, float(v.rx_bps or 0.0)) for v in with_counters)
        return f"↑ {netcommon.fmt_rate(up_total)}", f"↓ {netcommon.fmt_rate(down_total)}"

    def update_live(self, views) -> None:
        self.views = list(views)
        summary = self._summary_text(self.views, self.mask)
        if self.summary_label.full_text() != summary:
            self.summary_label.set_full_text(summary)
        up_text, down_text = self._speed_texts(self.views)
        if self.up_label.text() != up_text:
            self.up_label.setText(up_text)
        if self.down_label.text() != down_text:
            self.down_label.setText(down_text)

    def update_data(self, views, statuses, expanded, mask, title="") -> None:
        """Update labels/badges/counts in place without recreating the header."""
        self.views = list(views)
        self.mask = bool(mask)
        self._expanded = bool(expanded)
        chevron = "▾" if expanded else "▸"
        if self._chevron_label.text() != chevron:
            self._chevron_label.setText(chevron)
        if views:
            first = views[0]
            name = title or first.app_name
            if self._app_label.text() != name:
                self._app_label.setText(name)
        active_n = sum(1 for v in self.views if not v.is_listening)
        listening_n = len(self.views) - active_n
        count_bits = []
        if active_n:
            count_bits.append(f"{active_n} active")
        if listening_n:
            count_bits.append(f"{listening_n} listening")
        _update_badge(self._count_badge, " · ".join(count_bits) or "0 active", "neutral")
        counts = {"waiting": 0, "allowed": 0, "blocked": 0, "neutral": 0}
        for view in self.views:
            _label, kind = statuses.get(view.key, ("", "neutral"))
            counts[kind if kind in counts else "neutral"] += 1
        for kind in ("waiting", "allowed", "blocked"):
            badge = self._status_badges[kind]
            count = counts.get(kind, 0)
            if count:
                if badge.text() != f"{count} {kind}":
                    badge.setText(f"{count} {kind}")
            hidden = not bool(count)
            if badge.isHidden() != hidden:
                badge.setVisible(not hidden)
        remote = any(v.is_remote_access for v in self.views)
        # isVisible() is false whenever the Activity page is hidden; use the
        # explicit hidden state so a badge cannot go stale while on another tab.
        if self._remote_badge.isHidden() != (not remote):
            self._remote_badge.setVisible(remote)
        self.update_live(self.views)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.toggled.emit(self.group_key)
        super().mousePressEvent(event)

    def contextMenuEvent(self, event):
        if self.views:
            self.context_requested.emit(self.views[0], event.globalPos())
        event.accept()


class TreeSectionHeader(QtWidgets.QFrame):
    """Simple collapsible section header used to tuck system rows away."""

    toggled = pyqtSignal(bool)

    def __init__(self, title: str, count: int, expanded: bool = False, parent=None):
        super().__init__(parent)
        self.expanded = bool(expanded)
        self.setObjectName("AppTreeHeader")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Click to show or hide this section")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(7)
        chevron = QtWidgets.QLabel("▾" if self.expanded else "▸")
        chevron.setObjectName("TreeChevron")
        chevron.setFixedWidth(14)
        layout.addWidget(chevron, 0, Qt.AlignVCenter)
        label = QtWidgets.QLabel(title)
        label.setObjectName("RowTitle")
        layout.addWidget(label)
        layout.addWidget(make_badge(f"{count} item" + ("s" if count != 1 else ""), "neutral"))
        layout.addStretch(1)
        for lbl in self.findChildren(QtWidgets.QLabel):
            lbl.setAttribute(Qt.WA_TransparentForMouseEvents, True)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.toggled.emit(not self.expanded)
        super().mousePressEvent(event)


class ConnectionRow(QtWidgets.QFrame):
    clicked = pyqtSignal(object)
    context_requested = pyqtSignal(object, object)

    def __init__(
        self,
        view: ConnectionView,
        status_label: str,
        status_kind: str,
        mask: bool,
        selected: bool = False,
        now: float | None = None,
        show_app: bool = True,
        parent=None,
    ):
        super().__init__(parent)
        self.view = view
        self.setObjectName("ConnectionRow")
        self.setCursor(Qt.PointingHandCursor)
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        if selected:
            self.setProperty("selected", True)
            self.setStyleSheet("QFrame#ConnectionRow[selected=\"true\"] { border: 2px solid palette(highlight); }")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(9, 5, 9, 5)
        layout.setSpacing(8)
        self._show_app = bool(show_app)
        if show_app:
            icon_label = QtWidgets.QLabel()
            icon_label.setPixmap(
                favicons.app_badge_pixmap(
                    app_icon(
                        view.app_path or view.app_name,
                        view.process_command.split() if view.process_command else [],
                        30,
                    ),
                    view,
                    30,
                    mask,
                )
            )
            layout.addWidget(icon_label, 0, Qt.AlignVCenter)
            self._icon_label = icon_label
        else:
            icon_label = QtWidgets.QLabel()
            icon_label.setPixmap(
                favicons.destination_pixmap_for_view(view, 21, mask)
            )
            icon_label.setFixedSize(21, 21)
            layout.addWidget(icon_label, 0, Qt.AlignVCenter)
            self._icon_label = icon_label
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(1)
        top = QtWidgets.QHBoxLayout()
        if show_app:
            app_label = QtWidgets.QLabel(view.app_name)
            app_label.setObjectName("RowTitle")
            top.addWidget(app_label)
        if view.is_remote_access:
            top.addWidget(make_badge("Remote access", "blocked"))
        status_badge = make_badge(status_label, status_kind)
        self._status_badge = status_badge
        self._status_label = status_label
        self._status_kind = status_kind
        self._apply_kind(status_kind)
        top.addWidget(status_badge)
        top.addStretch(1)
        text_col.addLayout(top)
        dest = display_destination(view, mask)
        service = display_service(view, mask)
        bottom = ElidedLabel(f"{dest}  ·  {service}")
        bottom.setObjectName("RowSubtitle" if show_app else "RowTitle")
        self._bottom_label = bottom
        text_col.addWidget(bottom)
        if view.is_listening:
            direction_text = "Listening · info only"
        elif view.is_inbound:
            direction_text = "Receiving · info only"
        else:
            direction_text = view.direction
        meta_line = ElidedLabel(f"{direction_text} · {format_last_seen(view, now)}")
        meta_line.setObjectName("MutedLabel")
        self._meta_label = meta_line
        self.mask = bool(mask)
        text_col.addWidget(meta_line)
        layout.addLayout(text_col, 1)
        up_text, down_text, speed_tip = connection_speed_texts(view)
        speed_col = QtWidgets.QVBoxLayout()
        speed_col.setSpacing(1)
        up_label = QtWidgets.QLabel(up_text)
        up_label.setObjectName("RowSpeed")
        up_label.setAlignment(Qt.AlignRight)
        up_label.setToolTip(speed_tip)
        down_label = QtWidgets.QLabel(down_text)
        down_label.setObjectName("RowSpeed")
        down_label.setAlignment(Qt.AlignRight)
        down_label.setToolTip(speed_tip)
        self._up_label = up_label
        self._down_label = down_label
        speed_col.addWidget(up_label)
        speed_col.addWidget(down_label)
        layout.addLayout(speed_col)

    def _apply_kind(self, kind: str) -> None:
        kind = str(kind or "neutral").lower()
        if kind not in ("allowed", "blocked", "waiting", "neutral"):
            kind = "neutral"
        try:
            if self.property("kind") == kind:
                return
            self.setProperty("kind", kind)
            style = self.style()
            if style is not None:
                style.unpolish(self)
                style.polish(self)
        except Exception:
            pass

    def update_status(self, status_label: str, status_kind: str) -> None:
        if (
            self._status_label == status_label
            and self._status_kind == status_kind
        ):
            return
        self._status_label = status_label
        self._status_kind = status_kind
        _update_badge(self._status_badge, status_label, status_kind)
        self._apply_kind(status_kind)

    def update_live(self, view: ConnectionView, now: float | None = None) -> None:
        self.view = view
        dest = display_destination(view, self.mask)
        service = display_service(view, self.mask)
        bottom_text = f"{dest}  ·  {service}"
        if self._bottom_label.full_text() != bottom_text:
            self._bottom_label.set_full_text(bottom_text)
        if view.is_listening:
            direction_text = "Listening · info only"
        elif view.is_inbound:
            direction_text = "Receiving · info only"
        else:
            direction_text = view.direction
        meta_text = f"{direction_text} · {format_last_seen(view, now)}"
        if self._meta_label.full_text() != meta_text:
            self._meta_label.set_full_text(meta_text)
        up_text, down_text, speed_tip = connection_speed_texts(view)
        if self._up_label.text() != up_text:
            self._up_label.setText(up_text)
        if self._down_label.text() != down_text:
            self._down_label.setText(down_text)
        self._up_label.setToolTip(speed_tip)
        self._down_label.setToolTip(speed_tip)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.view)
        super().mousePressEvent(event)

    def contextMenuEvent(self, event):
        self.context_requested.emit(self.view, event.globalPos())
        event.accept()


def _network_endpoint(host, port, mask: bool) -> str:
    if mask:
        return "Hidden destination"
    text = str(host or "?").strip() or "?"
    port_value = port if port not in (None, 0, "0", "") else "*"
    return display_endpoint(text, port_value, False)


def _network_owner_text(view: ConnectionView, mask: bool) -> str:
    if mask:
        return "Hidden destination"
    dest = view.destination
    label = str(getattr(dest, "category_label", "") or "").strip()
    plain = str(getattr(dest, "plain", "") or "").strip()
    if str(getattr(dest, "category", "") or "") == "public":
        return plain or label or "Unknown destination"
    return label or plain or "Unknown destination"


class NetworkRow(QtWidgets.QFrame):
    """Compact netstat-style socket row for the Network page."""

    clicked = pyqtSignal(object)
    context_requested = pyqtSignal(object, object)

    def __init__(
        self,
        view: ConnectionView,
        mask: bool = False,
        selected: bool = False,
        parent=None,
    ):
        super().__init__(parent)
        self.view = view
        self.key = view.key
        self.mask = bool(mask)
        self.setObjectName("NetworkRow")
        self.setCursor(Qt.PointingHandCursor)
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setProperty("selected", bool(selected))
        self.setContextMenuPolicy(Qt.DefaultContextMenu)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(8, 4, 8, 4)
        layout.setSpacing(10)

        proc_wrap = QtWidgets.QWidget()
        proc_wrap.setSizePolicy(
            QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred
        )
        proc_layout = QtWidgets.QHBoxLayout(proc_wrap)
        proc_layout.setContentsMargins(0, 0, 0, 0)
        proc_layout.setSpacing(6)
        self._icon_label = QtWidgets.QLabel()
        self._icon_label.setFixedSize(20, 20)
        proc_layout.addWidget(self._icon_label, 0, Qt.AlignVCenter)
        proc_text = QtWidgets.QVBoxLayout()
        proc_text.setContentsMargins(0, 0, 0, 0)
        proc_text.setSpacing(0)
        self._name_label = ElidedLabel("")
        self._name_label.setObjectName("NetworkProcess")
        proc_text.addWidget(self._name_label)
        self._pid_label = QtWidgets.QLabel("")
        self._pid_label.setObjectName("NetworkPid")
        self._pid_label.setSizePolicy(
            QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred
        )
        proc_text.addWidget(self._pid_label)
        proc_layout.addLayout(proc_text, 1)
        layout.addWidget(proc_wrap, 30)

        self._local_label = self._make_column_label("NetworkEndpoint")
        self._remote_label = self._make_column_label("NetworkEndpoint")
        self._service_label = self._make_column_label("NetworkService")
        self._owner_label = self._make_column_label("NetworkOwner")
        self._state_label = self._make_column_label("NetworkState")
        layout.addWidget(self._local_label, 22)
        layout.addWidget(self._remote_label, 22)
        layout.addWidget(self._service_label, 20)
        layout.addWidget(self._owner_label, 24)
        layout.addWidget(self._state_label, 13)
        self.update_view(view, mask)

    @staticmethod
    def _make_column_label(object_name: str) -> ElidedLabel:
        label = ElidedLabel("")
        label.setObjectName(object_name)
        return label

    @staticmethod
    def _set_text(label: QtWidgets.QLabel, text: str, tooltip: str = "") -> None:
        text = str(text or "")
        if isinstance(label, ElidedLabel):
            if label.full_text() != text:
                label.set_full_text(text)
        elif label.text() != text:
            label.setText(text)
        if label.toolTip() != tooltip:
            label.setToolTip(tooltip)

    def update_view(self, view: ConnectionView, mask: bool | None = None) -> None:
        self.view = view
        self.key = view.key
        if mask is not None:
            self.mask = bool(mask)
        mask = self.mask
        args = view.process_command.split() if view.process_command else []
        try:
            pix = app_icon(
                view.app_path or view.app_name or "application-x-executable",
                args,
                20,
            ).pixmap(20, 20)
            if pix is not None and not pix.isNull():
                self._icon_label.setPixmap(pix)
        except Exception:
            pass
        app_name = view.app_name or "Background process"
        self._set_text(
            self._name_label,
            app_name,
            view.app_path or view.process_command or app_name,
        )
        pid_text = f"pid {view.process_pid}" if view.process_pid else "pid ?"
        if view.process_user and not mask:
            pid_text += f" · {view.process_user}"
        self._set_text(self._pid_label, pid_text, pid_text)
        self._set_text(
            self._local_label,
            _network_endpoint(view.local_host, view.local_port, mask),
            f"Local {view.local_host}:{view.local_port}",
        )
        self._set_text(
            self._remote_label,
            _network_endpoint(view.remote_host, view.remote_port, mask),
            f"Remote {view.remote_host}:{view.remote_port}",
        )
        service_text = "Hidden details" if mask else (view.service_label or "—")
        self._set_text(
            self._service_label,
            service_text,
            "Hidden details" if mask else (view.service_purpose or view.service_label or ""),
        )
        owner_text = _network_owner_text(view, mask)
        dest = view.destination
        owner_tip = "Hidden destination" if mask else " · ".join(
            part
            for part in (
                dest.display_plain,
                dest.owner,
                dest.country,
                dest.asn,
                dest.ptr_text if dest.ptr_state == "ok" else "",
            )
            if part
        )
        self._set_text(self._owner_label, owner_text, owner_tip)
        proto = str(view.proto or "?").strip()
        state = str(view.state or "?").strip()
        self._set_text(self._state_label, f"{proto} {state}", f"{proto} {state}")

    def set_selected(self, selected: bool) -> None:
        selected = bool(selected)
        try:
            if bool(self.property("selected")) == selected:
                return
            self.setProperty("selected", selected)
            style = self.style()
            if style is not None:
                style.unpolish(self)
                style.polish(self)
        except Exception:
            pass

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.key)
        super().mousePressEvent(event)

    def contextMenuEvent(self, event):
        self.context_requested.emit(self.key, event.globalPos())
        event.accept()


class NetworkDetailDrawer(QtWidgets.QFrame):
    """Read-only socket detail panel modelled on Netwatch's TUI detail view."""

    closed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("InspectorDrawer")
        self.setMinimumWidth(360)
        self.setMaximumWidth(430)
        self.view: ConnectionView | None = None
        self.mask = False
        self._live_labels: dict = {}
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
        header = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("Socket details")
        title.setObjectName("SectionTitle")
        header.addWidget(title)
        header.addStretch(1)
        close = QtWidgets.QToolButton()
        close.setText("✕")
        close.setToolTip("Close socket details")
        close.setAutoRaise(True)
        close.clicked.connect(self._on_close)
        header.addWidget(close)
        root.addLayout(header)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._scroll = scroll
        holder = QtWidgets.QWidget()
        self._content = QtWidgets.QVBoxLayout(holder)
        self._content.setContentsMargins(0, 0, 0, 0)
        self._content.setSpacing(5)
        scroll.setWidget(holder)
        root.addWidget(scroll, 1)

    def _on_close(self) -> None:
        self.setVisible(False)
        self.view = None
        self.closed.emit()

    @staticmethod
    def _detail_row(label: str, value: str) -> tuple:
        row = QtWidgets.QHBoxLayout()
        row.setSpacing(6)
        key = QtWidgets.QLabel(f"{label}:")
        key.setObjectName("MutedLabel")
        key.setMinimumWidth(110)
        key.setMaximumWidth(135)
        key.setWordWrap(True)
        val = QtWidgets.QLabel(value)
        val.setWordWrap(True)
        val.setMinimumWidth(0)
        val.setTextInteractionFlags(Qt.TextSelectableByMouse)
        row.addWidget(key, 0, Qt.AlignTop)
        row.addWidget(val, 1)
        return row, val

    def set_view(self, view: ConnectionView, mask: bool) -> None:
        previous_key = self.view.key if self.view is not None else None
        scroll_pos = (
            self._scroll.verticalScrollBar().value()
            if previous_key == view.key
            else 0
        )
        self.view = view
        self.mask = bool(mask)
        mask = bool(mask)
        clear_layout(self._content)
        self._live_labels = {}
        args = view.process_command.split() if view.process_command else []
        top = QtWidgets.QHBoxLayout()
        top.setSpacing(8)
        icon = QtWidgets.QLabel()
        try:
            base = app_icon(
                view.app_path or view.app_name or "application-x-executable",
                args,
                36,
            )
            icon.setPixmap(favicons.app_badge_pixmap(base, view, 36, mask))
        except Exception:
            pass
        top.addWidget(icon, 0, Qt.AlignTop)
        col = QtWidgets.QVBoxLayout()
        col.setSpacing(2)
        name = QtWidgets.QLabel(view.app_name or "Background process")
        name.setObjectName("DrawerTitle")
        name.setWordWrap(True)
        col.addWidget(name)
        if view.app_description:
            desc = QtWidgets.QLabel(view.app_description)
            desc.setObjectName("MutedLabel")
            desc.setWordWrap(True)
            col.addWidget(desc)
        direction = view.direction
        if view.is_listening:
            direction = "Listening · info only"
        elif view.is_inbound and not direction.startswith("Info only"):
            direction = f"{direction} · info only"
        badge_row = QtWidgets.QHBoxLayout()
        badge_row.setSpacing(6)
        badge_row.addWidget(
            make_badge(
                direction,
                "waiting" if (view.is_inbound and not view.is_listening) else "neutral",
            )
        )
        if view.is_loopback:
            badge_row.addWidget(make_badge("Loopback", "allowed"))
        if view.is_remote_access:
            badge_row.addWidget(make_badge("Remote access", "blocked"))
        badge_row.addStretch(1)
        col.addLayout(badge_row)
        top.addLayout(col, 1)
        self._content.addLayout(top)

        speed_text = (
            f"{connection_speed_texts(view)[0]}  {connection_speed_texts(view)[1]}"
            if view.has_traffic_counters
            else "Not available for this connection type"
        )
        transferred_text = (
            f"Sent {netcommon.fmt_bytes(view.tx_total)} · Received {netcommon.fmt_bytes(view.rx_total)}"
            if view.has_traffic_counters
            else "Not available"
        )
        rows = [
            ("Process", f"{view.app_name or 'Background process'} · pid {view.process_pid or '?'}"),
            ("User", view.process_user or "Unknown"),
            ("Process path", view.app_path or "Not visible (owned by another user)"),
            (
                "Command",
                "Hidden details" if mask else (view.process_command or "Not available"),
            ),
            ("Direction", direction),
            (
                "Protocol / state",
                f"{str(view.proto or '?').upper()} {str(view.state or '?')}",
            ),
            (
                "Local endpoint",
                display_endpoint(
                    view.local_host,
                    view.local_port if view.local_port else "*",
                    mask,
                ),
            ),
            (
                "Remote endpoint",
                display_endpoint(
                    view.remote_host,
                    view.remote_port if view.remote_port else "*",
                    mask,
                ),
            ),
            ("Service", display_service(view, mask)),
            ("Destination", display_destination(view, mask)),
            ("Network / owner", _network_owner_text(view, mask)),
            (
                "ASN",
                (view.destination.asn or "Not available")
                if not mask
                else "Hidden destination",
            ),
            ("PTR", display_ptr(view.destination, mask)),
            ("Live speed", speed_text),
            ("Transferred", transferred_text),
        ]
        for label, value in rows:
            row_layout, val_label = self._detail_row(label, value)
            self._content.addLayout(row_layout)
            if label in ("Live speed", "Transferred"):
                self._live_labels[label] = val_label
        note = QtWidgets.QLabel(
            "Live socket view from Gatekeeper's connection monitor. "
            "Right-click a row to block the app or that destination."
        )
        note.setObjectName("InfoBox")
        note.setWordWrap(True)
        self._content.addWidget(note)
        self.setVisible(True)
        preserve_scroll(self._scroll, scroll_pos)

    def update_live(self, view: ConnectionView, mask: bool) -> None:
        self.view = view
        labels = getattr(self, "_live_labels", {})
        if "Live speed" in labels:
            if view.has_traffic_counters:
                up, down, _tip = connection_speed_texts(view)
                text = f"{up}  {down}"
            else:
                text = "Not available for this connection type"
            if labels["Live speed"].text() != text:
                labels["Live speed"].setText(text)
        if "Transferred" in labels:
            if view.has_traffic_counters:
                text = (
                    f"Sent {netcommon.fmt_bytes(view.tx_total)} · "
                    f"Received {netcommon.fmt_bytes(view.rx_total)}"
                )
            else:
                text = "Not available"
            if labels["Transferred"].text() != text:
                labels["Transferred"].setText(text)


class InspectorDrawer(QtWidgets.QFrame):
    decision_requested = pyqtSignal(object, str, str, str)
    closed = pyqtSignal()

    def __init__(self, controller, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.view: ConnectionView | None = None
        self._busy = False
        self._busy_key = None
        self._action_buttons: list = []
        self.setObjectName("InspectorDrawer")
        self.setMinimumWidth(400)
        self.setMaximumWidth(450)
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
        header = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("Connection details")
        title.setObjectName("SectionTitle")
        header.addWidget(title)
        header.addStretch(1)
        close = QtWidgets.QToolButton()
        close.setText("✕")
        close.setToolTip("Close details")
        close.setAutoRaise(True)
        close.clicked.connect(self._on_close)
        header.addWidget(close)
        root.addLayout(header)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._scroll = scroll
        self._content_holder = QtWidgets.QWidget()
        self._content_holder.setSizePolicy(
            QtWidgets.QSizePolicy.Preferred, QtWidgets.QSizePolicy.Preferred
        )
        self._content = QtWidgets.QVBoxLayout(self._content_holder)
        self._content.setContentsMargins(0, 0, 0, 0)
        self._content.setSpacing(6)
        scroll.setWidget(self._content_holder)
        root.addWidget(scroll, 1)

    def _on_close(self) -> None:
        self.setVisible(False)
        self.view = None
        self.closed.emit()

    def set_connection(self, view: ConnectionView) -> None:
        previous_key = self.view.key if self.view is not None else None
        scroll_pos = (
            self._scroll.verticalScrollBar().value()
            if previous_key == view.key
            else 0
        )
        self.view = view
        # Old action buttons are deleted below; drop stale references before
        # any deferred deletion so set_busy() never touches dead widgets.
        self._action_buttons = []
        clear_layout(self._content)
        mask = self.controller.mask
        path = view.app_path or view.app_name
        args = view.process_command.split() if view.process_command else []
        info = app_info(path, args)
        top = QtWidgets.QHBoxLayout()
        icon = QtWidgets.QLabel()
        icon.setPixmap(
            favicons.app_badge_pixmap(
                app_icon(path, args, 38),
                view,
                38,
                mask,
            )
        )
        top.addWidget(icon)
        name_col = QtWidgets.QVBoxLayout()
        name = QtWidgets.QLabel(info.name if view.app_path else view.app_name)
        name.setObjectName("DrawerTitle")
        name.setWordWrap(True)
        name_col.addWidget(name)
        if view.app_description:
            desc = QtWidgets.QLabel(view.app_description)
            desc.setObjectName("MutedLabel")
            desc.setWordWrap(True)
            name_col.addWidget(desc)
        top.addLayout(name_col, 1)
        self._content.addLayout(top)
        status_label, status_kind = self.controller.permission_status(view)
        dest_row = QtWidgets.QHBoxLayout()
        dest_row.setSpacing(8)
        dest_icon = QtWidgets.QLabel()
        dest_icon.setPixmap(favicons.destination_pixmap_for_view(view, 20, mask))
        dest_icon.setFixedSize(20, 20)
        dest_row.addWidget(dest_icon, 0, Qt.AlignTop)
        dest_label = QtWidgets.QLabel(display_destination(view, mask))
        dest_label.setWordWrap(True)
        dest_row.addWidget(dest_label, 1)
        self._content.addLayout(dest_row)
        service_label = QtWidgets.QLabel(display_service(view, mask))
        service_label.setWordWrap(True)
        self._content.addWidget(service_label)
        badge_row = QtWidgets.QHBoxLayout()
        badge_row.addWidget(make_badge(status_label, status_kind))
        badge_row.addStretch(1)
        self._content.addLayout(badge_row)

        if view.is_inbound:
            info_box = QtWidgets.QLabel(
                "Receiving connections are shown for information only. App "
                "permissions control connections an app starts (sending). "
                "Gatekeeper does not change system firewall rules."
            )
            info_box.setObjectName("InfoBox")
            info_box.setWordWrap(True)
            self._content.addWidget(info_box)
        elif not view.app_path:
            info_box = QtWidgets.QLabel(
                "Another user or the system owns this process, so Gatekeeper "
                "cannot see which app owns it and cannot create an app permission "
                "for it here. It is shown for information only."
            )
            info_box.setObjectName("InfoBox")
            info_box.setWordWrap(True)
            self._content.addWidget(info_box)
        else:
            scope_label = QtWidgets.QLabel("What should this permission cover?")
            scope_label.setObjectName("MutedLabel")
            scope_label.setWordWrap(True)
            self._content.addWidget(scope_label)
            scope_combo = QtWidgets.QComboBox()
            scope_combo.setSizeAdjustPolicy(
                QtWidgets.QComboBox.AdjustToMinimumContentsLengthWithIcon
            )
            scope_combo.setMinimumContentsLength(8)
            scope_combo.setSizePolicy(
                QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Fixed
            )
            choices = _scope_choices_for_view(view, mask)
            for label, scope in choices:
                scope_combo.addItem(label, scope)
            self._content.addWidget(scope_combo)
            scope_detail = QtWidgets.QLabel(_scope_detail_for_view(SCOPE_APP, view, mask))
            scope_detail.setObjectName("MutedLabel")
            scope_detail.setWordWrap(True)
            self._content.addWidget(scope_detail)
            scope_combo.currentIndexChanged.connect(
                lambda _idx, combo=scope_combo, lbl=scope_detail, v=view, m=mask: lbl.setText(
                    _scope_detail_for_view(combo.currentData() or SCOPE_APP, v, m)
                )
            )
            buttons = QtWidgets.QGridLayout()
            buttons.setHorizontalSpacing(6)
            buttons.setVerticalSpacing(6)
            allow_once = QtWidgets.QPushButton("Allow once")
            allow_once.setObjectName("PrimaryButton")
            always_allow = QtWidgets.QPushButton("Always allow")
            always_allow.setObjectName("SecondaryButton")
            block = QtWidgets.QPushButton("Block")
            block.setObjectName("DangerButton")
            self._action_buttons = [allow_once, always_allow, block]
            for btn in self._action_buttons:
                btn.setAutoDefault(False)
                btn.setDefault(False)
                btn.setMinimumHeight(36)
                btn.setMinimumWidth(0)
                btn.setSizePolicy(
                    QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
                )
                if self._busy:
                    btn.setEnabled(False)
            buttons.addWidget(allow_once, 0, 0)
            buttons.addWidget(always_allow, 0, 1)
            buttons.addWidget(block, 1, 0, 1, 2)
            buttons.setColumnStretch(0, 1)
            buttons.setColumnStretch(1, 1)
            self._content.addLayout(buttons)

            def scope() -> str:
                return scope_combo.currentData() or SCOPE_APP

            allow_once.clicked.connect(
                lambda: self._emit_decision(view, "allow", DURATION_ONCE, scope())
            )
            always_allow.clicked.connect(
                lambda: self._emit_decision(view, "allow", DURATION_ALWAYS, scope())
            )
            block.clicked.connect(
                lambda: self._emit_decision(view, "deny", DURATION_ALWAYS, scope())
            )
            explain = QtWidgets.QLabel("")
            explain.setObjectName("InfoBox")
            explain.setWordWrap(True)

            def _update_explain(_index: int = 0) -> None:
                scope_val = scope_combo.currentData() or SCOPE_APP
                scope_label = describe_scope(scope_val).lower()
                explain.setText(
                    "Allow once lets just this connection through. Always allow remembers "
                    f"the permission ({scope_label}) until you remove it in Permissions. "
                    f"Block stops this app ({scope_label}); you can undo it for 10 seconds "
                    "or remove it later."
                )

            _update_explain()
            scope_combo.currentIndexChanged.connect(_update_explain)
            self._content.addWidget(explain)

        details_title = QtWidgets.QLabel("Details")
        details_title.setObjectName("SectionTitle")
        self._content.addWidget(details_title)
        self._detail_values = {}
        for label, value in _technical_details_for_view(view, mask):
            grid_row = QtWidgets.QHBoxLayout()
            grid_row.setSpacing(6)
            key = QtWidgets.QLabel(f"{label}:")
            key.setObjectName("MutedLabel")
            key.setMinimumWidth(112)
            key.setMaximumWidth(132)
            key.setWordWrap(True)
            val = QtWidgets.QLabel(value)
            val.setWordWrap(True)
            val.setMinimumWidth(0)
            val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            grid_row.addWidget(key, 0, Qt.AlignTop)
            grid_row.addWidget(val, 1)
            self._content.addLayout(grid_row)
            if label in ("Live speed", "Transferred"):
                self._detail_values[label] = val
        what = QtWidgets.QLabel(
            "What is this? Gatekeeper shows what your apps are doing on the "
            "network. Permissions you create here are sent to OpenSnitch's "
            "protection service for enforcement. Incoming connections are shown "
            "read-only because they are not governed by app permissions."
        )
        what.setObjectName("InfoBox")
        what.setWordWrap(True)
        self._content.addWidget(what)
        self.setVisible(True)
        preserve_scroll(self._scroll, scroll_pos)

    def update_live(self, view: ConnectionView) -> None:
        """Refresh just speed/transferred labels without rebuilding the drawer."""
        self.view = view
        labels = getattr(self, "_detail_values", {})
        if "Live speed" in labels:
            if view.has_traffic_counters:
                up, down, _tip = connection_speed_texts(view)
                text = f"{up}  {down}"
            else:
                text = "Not available for this connection type"
            if labels["Live speed"].text() != text:
                labels["Live speed"].setText(text)
        if "Transferred" in labels:
            if view.has_traffic_counters:
                text = (
                    f"Sent {netcommon.fmt_bytes(view.tx_total)} · "
                    f"Received {netcommon.fmt_bytes(view.rx_total)}"
                )
            else:
                text = "Not available"
            if labels["Transferred"].text() != text:
                labels["Transferred"].setText(text)

    def set_busy(self, busy: bool, key=None) -> None:
        self._busy = bool(busy)
        self._busy_key = key if busy else None
        # Inspector decisions are single-flight globally: another row's
        # buttons stay disabled until the in-flight operation finishes.
        disabled = self._busy
        for btn in list(getattr(self, "_action_buttons", ())):
            try:
                btn.setEnabled(not disabled)
            except RuntimeError:
                pass

    def _emit_decision(self, view, action, duration, scope) -> None:
        # Prevent double-clicks from queueing duplicate async rule creation;
        # the drawer is rebuilt/refreshed when the operation completes.
        if self._busy:
            return
        self.set_busy(True, getattr(view, "key", None))
        self.decision_requested.emit(view, action, duration, scope)


# ---------------------------------------------------------------------------
# Permission rows
# ---------------------------------------------------------------------------


class PresetTile(QtWidgets.QFrame):
    """Compact selectable tile wrapping a checkbox for Settings presets."""

    def __init__(self, name: str, hint: str, tooltip: str, parent=None):
        super().__init__(parent)
        self.setObjectName("ServiceTile")
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip(tooltip)
        self.setProperty("checked", False)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 9)
        layout.setSpacing(2)
        self.check = QtWidgets.QCheckBox(name.replace("&", "&&"))
        self.check.setObjectName("ServiceCheck")
        self.check.setToolTip(tooltip)
        self.check.setCursor(Qt.PointingHandCursor)
        layout.addWidget(self.check)
        self.hint = QtWidgets.QLabel(hint)
        self.hint.setObjectName("TileHint")
        self.hint.setWordWrap(True)
        self.hint.setIndent(26)
        self.hint.setToolTip(tooltip)
        self.hint.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        layout.addWidget(self.hint)
        self.check.toggled.connect(self.sync_checked)

    def sync_checked(self, *_args) -> None:
        checked = bool(self.check.isChecked())
        if self.property("checked") == checked:
            return
        self.setProperty("checked", checked)
        try:
            self.style().unpolish(self)
            self.style().polish(self)
        except Exception:
            pass

    def mousePressEvent(self, event):
        if (
            event.button() == Qt.LeftButton
            and self.check.isEnabled()
            and self.isEnabled()
        ):
            self.check.toggle()
            event.accept()
            return
        super().mousePressEvent(event)


class PermissionRow(QtWidgets.QFrame):
    toggle_requested = pyqtSignal(object, bool)
    delete_requested = pyqtSignal(object)

    def __init__(self, rule, mask: bool = False, parent=None, compact: bool = False):
        super().__init__(parent)
        self.rule = rule
        self.setObjectName("PermissionRow")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        ident = app_identifier_for_rule(rule)
        icon_label = QtWidgets.QLabel()
        if ident:
            icon_pix = app_icon(ident, [], 30).pixmap(30, 30)
        else:
            icon_pix = icons.app_letter_icon("All", 30).pixmap(30, 30)
        icon_label.setPixmap(icon_pix)

        sentence = QtWidgets.QLabel(masked_rule_sentence(rule, mask))
        sentence.setWordWrap(True)
        sentence.setObjectName("PermissionSentence" if rule.enabled else "MutedLabel")
        sub_bits = [_sampled_rule_scope_label(rule, mask)]
        if duration_group(rule.duration) == "permanent":
            sub_bits.append("Pinned · Always")
        elif duration_group(rule.duration) == "session":
            sub_bits.append("◷ While app is open")
        if not rule.enabled:
            sub_bits.append("Turned off")
        sub = QtWidgets.QLabel(" · ".join(sub_bits))
        sub.setObjectName("MutedLabel")
        sub.setWordWrap(True)
        badge = make_badge(
            "Allowed" if rule.action == ACTION_ALLOW else "Blocked",
            "allowed" if rule.action == ACTION_ALLOW else "blocked",
        )
        if not rule.enabled:
            badge.setEnabled(False)
        self.toggle_box = QtWidgets.QCheckBox("On")
        self.toggle_box.setChecked(bool(rule.enabled))
        self.toggle_box.setToolTip("Turn this permission on or off")
        self.toggle_box.toggled.connect(self._on_toggled)
        delete = QtWidgets.QPushButton("Remove")
        delete.setObjectName("GhostButton")
        delete.setAutoDefault(False)
        delete.setToolTip("Remove this permission (undo available for 10 seconds)")
        delete.clicked.connect(self._on_delete_clicked)
        self.delete_button = delete

        if compact:
            outer = QtWidgets.QVBoxLayout(self)
            outer.setContentsMargins(7, 6, 7, 6)
            outer.setSpacing(4)
            top = QtWidgets.QHBoxLayout()
            top.setSpacing(8)
            top.addWidget(icon_label, 0, Qt.AlignTop)
            text_col = QtWidgets.QVBoxLayout()
            text_col.setSpacing(2)
            text_col.addWidget(sentence)
            text_col.addWidget(sub)
            top.addLayout(text_col, 1)
            outer.addLayout(top)
            controls = QtWidgets.QHBoxLayout()
            controls.setSpacing(8)
            controls.addWidget(badge, 0, Qt.AlignVCenter)
            controls.addStretch(1)
            controls.addWidget(self.toggle_box, 0, Qt.AlignVCenter)
            controls.addWidget(delete, 0, Qt.AlignVCenter)
            outer.addLayout(controls)
            return

        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(9, 6, 9, 6)
        layout.setSpacing(8)
        layout.addWidget(icon_label, 0, Qt.AlignTop)
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(2)
        text_col.addWidget(sentence)
        text_col.addWidget(sub)
        layout.addLayout(text_col, 1)
        layout.addWidget(badge, 0, Qt.AlignTop)
        layout.addWidget(self.toggle_box, 0, Qt.AlignTop)
        layout.addWidget(delete, 0, Qt.AlignTop)

    def _on_delete_clicked(self) -> None:
        self.delete_button.setEnabled(False)
        self.delete_requested.emit(self.rule)

    def _on_toggled(self, checked: bool) -> None:
        self.toggle_box.setEnabled(False)
        self.toggle_requested.emit(self.rule, bool(checked))

    def reset_toggle_enabled(self) -> None:
        self.toggle_box.setEnabled(True)


# ---------------------------------------------------------------------------
# App cards / app detail drawer
# ---------------------------------------------------------------------------


class AppCard(QtWidgets.QFrame):
    clicked = pyqtSignal(object)
    master_requested = pyqtSignal(str, str)
    expand_toggled = pyqtSignal(str)

    def __init__(self, app_data: dict, expanded: bool = False, parent=None):
        super().__init__(parent)
        self.app_data = app_data
        self.expanded = bool(expanded)
        self.setObjectName("AppCard")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(8, 4, 10, 4)
        layout.setSpacing(8)
        has_children = bool(
            app_data.get("live")
            or app_data.get("rules")
            or app_data.get("pending_count")
        )
        self.expand_button = QtWidgets.QToolButton()
        self.expand_button.setObjectName("TreeToggle")
        self.expand_button.setText("▾" if self.expanded else "▸")
        self.expand_button.setAutoRaise(True)
        self.expand_button.setFixedWidth(18)
        self.expand_button.setFixedHeight(24)
        self.expand_button.setToolTip(
            "Hide details" if self.expanded else "Show connections and permissions"
        )
        if has_children:
            self.expand_button.clicked.connect(
                lambda: self.expand_toggled.emit(str(app_data.get("key", "")))
            )
        else:
            self.expand_button.setEnabled(False)
            self.expand_button.setVisible(False)
        layout.addWidget(self.expand_button, 0, Qt.AlignVCenter)
        icon_label = QtWidgets.QLabel()
        icon_label.setPixmap(
            app_icon(app_data["icon_ident"], app_data.get("args", []), 28).pixmap(28, 28)
        )
        layout.addWidget(icon_label, 0, Qt.AlignVCenter)

        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(2)
        name_row = QtWidgets.QHBoxLayout()
        name_row.setSpacing(7)
        name = QtWidgets.QLabel(app_data["name"])
        name.setObjectName("CardTitle")
        name_row.addWidget(name, 0, Qt.AlignVCenter)
        identifier = app_data.get("identifier", "")
        badge_text, kind = self._badge_info(app_data)
        badge_label = make_badge(badge_text, kind)
        self._badge_label = badge_label
        name_row.addWidget(badge_label, 0, Qt.AlignVCenter)

        subtitle_bits = self._subtitle_text(app_data)
        subtitle = QtWidgets.QLabel(" · ".join(subtitle_bits))
        subtitle.setObjectName("MutedLabel")
        self._subtitle_label = subtitle
        if app_data.get("description"):
            subtitle.setToolTip(app_data["description"])
        name_row.addWidget(subtitle, 0, Qt.AlignVCenter)
        name_row.addStretch(1)
        text_col.addLayout(name_row)
        layout.addLayout(text_col, 1)

        if identifier:
            choices = QtWidgets.QFrame()
            choices.setObjectName("SegmentControl")
            choices_layout = QtWidgets.QHBoxLayout(choices)
            choices_layout.setContentsMargins(2, 2, 2, 2)
            choices_layout.setSpacing(2)
            self._buttons = {}
            self._button_group = QtWidgets.QButtonGroup(choices)
            self._button_group.setExclusive(True)
            for label, value, tip in (
                ("Allowed", "allowed", "Always allow this app to use the internet"),
                ("Blocked", "blocked", "Block this app from using the internet"),
                ("Ask me", "waiting", "Remove app-wide permissions; ask when it connects"),
            ):
                btn = QtWidgets.QPushButton(label)
                btn.setObjectName("CompactChip")
                btn.setCheckable(True)
                btn.setToolTip(tip)
                btn.setAutoDefault(False)
                btn.setCursor(Qt.PointingHandCursor)
                btn.setFixedHeight(23)
                btn.setMinimumWidth(90)
                btn.setSizePolicy(QtWidgets.QSizePolicy.Fixed, QtWidgets.QSizePolicy.Fixed)
                btn.clicked.connect(
                    lambda _checked=False, v=value: self._on_choice_clicked(v)
                )
                self._button_group.addButton(btn)
                choices_layout.addWidget(btn)
                self._buttons[value] = btn
            self._sync_buttons()
            layout.addWidget(choices, 0, Qt.AlignVCenter)
        else:
            self._buttons = {}
            self._button_group = None

    @staticmethod
    def _badge_info(app_data: dict) -> tuple[str, str]:
        state = app_data.get("state", "waiting")
        identifier = app_data.get("identifier", "")
        if not identifier:
            return "Info only", "neutral"
        if state == "allowed":
            return "Allowed", "allowed"
        if state == "blocked":
            return "Blocked", "blocked"
        if app_data.get("pending_count", 0) > 0:
            return "Waiting for you", "waiting"
        return "Asks each time", "neutral"

    @staticmethod
    def _subtitle_text(app_data: dict) -> list[str]:
        subtitle_bits = []
        live_views = list(app_data.get("live") or [])
        if live_views:
            active_n = sum(1 for v in live_views if not v.is_listening)
            listening_n = len(live_views) - active_n
            if active_n:
                subtitle_bits.append(f"{active_n} active")
            if listening_n:
                subtitle_bits.append(f"{listening_n} listening")
        if app_data.get("rules"):
            count = len(app_data["rules"])
            subtitle_bits.append(f"{count} permission" + ("s" if count != 1 else ""))
        if app_data.get("pending_count", 0):
            subtitle_bits.append(f"{app_data['pending_count']} waiting")
        if not subtitle_bits:
            subtitle_bits.append("No connections")
        return subtitle_bits

    def update_data(self, app_data: dict) -> None:
        """Refresh badge/subtitle/segment state in place for stable app cards."""
        self.app_data = app_data
        badge_text, kind = self._badge_info(app_data)
        _update_badge(self._badge_label, badge_text, kind)
        subtitle_text = " · ".join(self._subtitle_text(app_data))
        if self._subtitle_label.text() != subtitle_text:
            self._subtitle_label.setText(subtitle_text)
        description = app_data.get("description") or ""
        if self._subtitle_label.toolTip() != description:
            self._subtitle_label.setToolTip(description)
        self._sync_buttons()

    def _sync_buttons(self) -> None:
        state = self.app_data.get("state", "waiting")
        for value, btn in self._buttons.items():
            btn.setChecked(value == state)

    def _on_choice_clicked(self, value: str) -> None:
        # Clicking a chip must not make the UI look like the new permission is
        # already in force while the daemon request is still in flight, and an
        # exclusive group must never be left with nothing selected.
        self._sync_buttons()
        # Redundant clicks must be a true no-op: this used to promote a
        # session/timed "Blocked"/"Allowed" rule to a permanent Always rule.
        if value == self.app_data.get("state", "waiting"):
            return
        self.master_requested.emit(self.app_data.get("identifier", ""), value)

    def set_busy(self, busy: bool) -> None:
        for btn in self._buttons.values():
            btn.setEnabled(not busy)
        self._sync_buttons()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.app_data)
        super().mousePressEvent(event)


class AppDetailDrawer(QtWidgets.QFrame):
    closed = pyqtSignal()
    toggle_requested = pyqtSignal(object, bool)
    delete_requested = pyqtSignal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("InspectorDrawer")
        self.setMinimumWidth(390)
        self.setMaximumWidth(450)
        root = QtWidgets.QVBoxLayout(self)
        root.setContentsMargins(14, 10, 14, 10)
        root.setSpacing(6)
        header = QtWidgets.QHBoxLayout()
        title = QtWidgets.QLabel("App details")
        title.setObjectName("SectionTitle")
        header.addWidget(title)
        header.addStretch(1)
        close = QtWidgets.QToolButton()
        close.setText("✕")
        close.setToolTip("Close app details")
        close.setAutoRaise(True)
        close.clicked.connect(self._on_close)
        header.addWidget(close)
        root.addLayout(header)
        scroll = QtWidgets.QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QtWidgets.QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._scroll = scroll
        holder = QtWidgets.QWidget()
        self._content = QtWidgets.QVBoxLayout(holder)
        self._content.setContentsMargins(0, 0, 0, 0)
        self._content.setSpacing(5)
        scroll.setWidget(holder)
        root.addWidget(scroll, 1)

    @staticmethod
    def _set_live_label(label, view, mask: bool) -> None:
        up_text, down_text, _tip = connection_speed_texts(view)
        text = (
            f"• {display_destination(view, mask)} — {view.direction} · "
            f"{up_text} {down_text}"
        )
        if label.text() != text:
            label.setText(text)

    def update_live(self, app_data: dict, mask: bool) -> None:
        labels = getattr(self, "_live_labels", {})
        for view in app_data.get("live", [])[:8]:
            label = labels.get(view.key)
            if label is not None:
                self._set_live_label(label, view, mask)

    def _on_close(self):
        self.setVisible(False)
        self.closed.emit()

    def set_app(self, app_data: dict, mask: bool) -> None:
        ident = app_data.get("identifier")
        app_key = app_data.get("key") or ident
        same_app = (
            getattr(self, "_current_key", None) == app_key and app_key is not None
        )
        scroll_pos = self._scroll.verticalScrollBar().value() if same_app else 0
        self._current_key = app_key
        clear_layout(self._content)
        top = QtWidgets.QHBoxLayout()
        icon = QtWidgets.QLabel()
        base_icon = app_icon(app_data["icon_ident"], app_data.get("args", []), 36)
        live_views = list(app_data.get("live") or [])
        if live_views:
            icon.setPixmap(
                favicons.app_badge_pixmap(base_icon, live_views[0], 36, bool(mask))
            )
        else:
            icon.setPixmap(base_icon.pixmap(36, 36))
        top.addWidget(icon)
        col = QtWidgets.QVBoxLayout()
        name = QtWidgets.QLabel(app_data["name"])
        name.setObjectName("DrawerTitle")
        col.addWidget(name)
        if app_data.get("description"):
            desc = QtWidgets.QLabel(app_data["description"])
            desc.setObjectName("MutedLabel")
            desc.setWordWrap(True)
            col.addWidget(desc)
        state = app_data["state"]
        if not ident:
            state_text = "Info only — this process cannot be given an app permission here"
        else:
            state_text = {
                "allowed": "Internet access: Allowed",
                "blocked": "Internet access: Blocked",
            }.get(state, "Internet access: Asks each time")
        summary = QtWidgets.QLabel(state_text)
        summary.setWordWrap(True)
        col.addWidget(summary)
        top.addLayout(col, 1)
        self._content.addLayout(top)

        live_title = QtWidgets.QLabel("Requests now")
        live_title.setObjectName("SectionTitle")
        self._content.addWidget(live_title)
        self._live_labels = {}
        self._live_mask = bool(mask)
        if app_data["live"]:
            for view in app_data["live"][:8]:
                up_text, down_text, _tip = connection_speed_texts(view)
                line_row = QtWidgets.QWidget()
                line_layout = QtWidgets.QHBoxLayout(line_row)
                line_layout.setContentsMargins(0, 1, 0, 1)
                line_layout.setSpacing(7)
                fav_label = QtWidgets.QLabel()
                fav_label.setPixmap(
                    favicons.destination_pixmap_for_view(view, 20, mask)
                )
                fav_label.setFixedSize(20, 20)
                line_layout.addWidget(fav_label, 0, Qt.AlignTop)
                line = QtWidgets.QLabel()
                line.setWordWrap(True)
                self._live_labels[view.key] = line
                self._set_live_label(line, view, mask)
                line_layout.addWidget(line, 1)
                self._content.addWidget(line_row)
        else:
            empty = QtWidgets.QLabel("No active requests.")
            empty.setObjectName("MutedLabel")
            self._content.addWidget(empty)

        perm_title = QtWidgets.QLabel("Permissions")
        perm_title.setObjectName("SectionTitle")
        self._content.addWidget(perm_title)
        rules = app_data["rules"]
        if not rules:
            if not ident:
                empty_text = (
                    "Another user or the system owns this process, so Gatekeeper "
                    "cannot create a permission for it here."
                )
            else:
                empty_text = (
                    "No permissions yet — this app will ask when it connects."
                )
            empty = QtWidgets.QLabel(empty_text)
            empty.setObjectName("MutedLabel")
            empty.setWordWrap(True)
            self._content.addWidget(empty)
        else:
            permanent = [
                r
                for r in rules
                if duration_group(r.duration) == "permanent" and r.enabled
            ]
            session = [
                r
                for r in rules
                if duration_group(r.duration) == "session" and r.enabled
            ]
            other = [r for r in rules if r not in permanent and r not in session]
            for heading, items, muted in (
                ("Always (pinned)", permanent, False),
                ("While app is open", session, True),
                ("Other / turned off", other, True),
            ):
                if not items:
                    continue
                h = QtWidgets.QLabel(heading)
                h.setObjectName("MutedLabel")
                self._content.addWidget(h)
                for rule in items:
                    row = PermissionRow(rule, mask, compact=True)
                    row.toggle_requested.connect(self.toggle_requested.emit)
                    row.delete_requested.connect(self.delete_requested.emit)
                    self._content.addWidget(row)
            note = QtWidgets.QLabel(
                "Permissions shown here are enforced by OpenSnitch. Incoming "
                "connections are not controlled by app permissions."
            )
            note.setObjectName("InfoBox")
            note.setWordWrap(True)
            self._content.addWidget(note)
        self.setVisible(True)
        preserve_scroll(self._scroll, scroll_pos)


# ---------------------------------------------------------------------------
# Theme picker tile
# ---------------------------------------------------------------------------


class ThemeTile(QtWidgets.QPushButton):
    """Checkable preview tile used by the Settings appearance picker."""

    def __init__(self, theme_info: dict, selected: bool = False, parent=None):
        super().__init__(parent)
        self.theme_id = str(theme_info.get("id", "auto"))
        self.theme_info = dict(theme_info)
        self.setObjectName("ThemeTile")
        self.setCheckable(True)
        self.setChecked(bool(selected))
        self.setCursor(Qt.PointingHandCursor)
        self.setAutoDefault(False)
        self.setMinimumHeight(60)
        self.setSizePolicy(
            QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
        )
        name = str(theme_info.get("name", self.theme_id))
        desc = str(theme_info.get("description", ""))
        self.setAccessibleName(f"{name} theme")
        self.setToolTip(desc or name)

        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(7, 5, 8, 5)
        layout.setSpacing(8)

        preview = QtWidgets.QLabel()
        try:
            pm = theme.preview_pixmap(self.theme_id, 78, 46)
            if pm is not None and not pm.isNull():
                preview.setPixmap(pm)
        except Exception:
            pass
        preview.setFixedSize(78, 46)
        preview.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        layout.addWidget(preview, 0, Qt.AlignVCenter)

        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(1)
        meta = "DARK THEME" if theme_info.get("dark") else (
            "DESKTOP PALETTE" if self.theme_id == "auto" else "LIGHT THEME"
        )
        meta_label = QtWidgets.QLabel(meta)
        meta_label.setObjectName("ThemeMeta")
        meta_label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        text_col.addWidget(meta_label)
        name_label = QtWidgets.QLabel(name)
        name_label.setObjectName("ThemeName")
        name_label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        text_col.addWidget(name_label)
        desc_label = QtWidgets.QLabel(desc)
        desc_label.setObjectName("ThemeDesc")
        desc_label.setWordWrap(True)
        desc_label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        text_col.addWidget(desc_label)
        text_col.addStretch(1)
        layout.addLayout(text_col, 1)


# ---------------------------------------------------------------------------
# Welcome dialog
# ---------------------------------------------------------------------------


class WelcomeDialog(QtWidgets.QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Welcome to Gatekeeper")
        self.setModal(True)
        self.setMinimumWidth(520)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 14)
        layout.setSpacing(8)
        icon_row = QtWidgets.QHBoxLayout()
        shield = QtWidgets.QLabel()
        shield.setPixmap(icons.shield_pixmap("protected", 56))
        icon_row.addWidget(shield)
        title = QtWidgets.QLabel("Apps ask, you decide.")
        title.setObjectName("PageTitle")
        icon_row.addWidget(title, 1)
        layout.addLayout(icon_row)
        copy = QtWidgets.QLabel(
            "If you're away, the connection waits. Nothing is allowed or blocked "
            "until you choose."
        )
        copy.setWordWrap(True)
        copy.setObjectName("InfoBox")
        layout.addWidget(copy)

        promise = QtWidgets.QLabel(
            "New connections always ask. Nothing is allowed or blocked while you "
            "are away unless you choose it."
        )
        promise.setObjectName("MutedLabel")
        promise.setWordWrap(True)
        layout.addWidget(promise)

        carry = QtWidgets.QLabel(
            "Your existing OpenSnitch permissions were imported and are shown under "
            "Permissions. Gatekeeper does not change OpenSnitch's configuration, "
            "default action, or timed rules; existing rules keep working."
        )
        carry.setObjectName("InfoBox")
        carry.setWordWrap(True)
        layout.addWidget(carry)

        buttons = QtWidgets.QHBoxLayout()
        buttons.addStretch(1)
        cont = QtWidgets.QPushButton("Continue")
        cont.setObjectName("PrimaryButton")
        cont.setDefault(True)
        cont.clicked.connect(self.accept)
        buttons.addWidget(cont)
        layout.addLayout(buttons)


# ---------------------------------------------------------------------------
# Advanced mode dialog
# ---------------------------------------------------------------------------


class AdvancedDialog(QtWidgets.QDialog):
    def __init__(self, controller, parent=None):
        super().__init__(parent)
        self.controller = controller
        self.setWindowTitle("Gatekeeper — Advanced mode")
        self.resize(940, 620)
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        intro = QtWidgets.QLabel(
            "Raw details for troubleshooting. Simple decisions still happen on "
            "Activity, Apps and Permissions. Incoming connections are read-only."
        )
        intro.setWordWrap(True)
        intro.setObjectName("InfoBox")
        layout.addWidget(intro)
        tabs = QtWidgets.QTabWidget()
        layout.addWidget(tabs, 1)

        self._rules_table = QtWidgets.QTableWidget(0, 7)
        self._rules_table.setHorizontalHeaderLabels(
            ["Name", "Action", "Duration", "Enabled", "Operator", "Precedence", "Created"]
        )
        self._rules_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self._rules_table.horizontalHeader().setStretchLastSection(True)
        self._rules_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        tabs.addTab(self._rules_table, "Raw permissions")

        self._conns_table = QtWidgets.QTableWidget(0, 10)
        self._conns_table.setHorizontalHeaderLabels(
            [
                "App", "Process", "Proto/State", "Local", "Remote", "Purpose",
                "Up", "Down", "WHOIS/PTR", "Direction",
            ]
        )
        self._conns_table.setEditTriggers(QtWidgets.QAbstractItemView.NoEditTriggers)
        self._conns_table.horizontalHeader().setStretchLastSection(True)
        self._conns_table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectRows)
        tabs.addTab(self._conns_table, "Raw connections")

        self._config_view = QtWidgets.QPlainTextEdit()
        self._config_view.setReadOnly(True)
        self._config_view.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
        tabs.addTab(self._config_view, "Daemon config (read-only)")

        buttons = QtWidgets.QHBoxLayout()
        refresh = QtWidgets.QPushButton("Refresh")
        refresh.setAutoDefault(False)
        refresh.clicked.connect(self.refresh)
        buttons.addWidget(refresh)
        buttons.addStretch(1)
        close = QtWidgets.QPushButton("Close")
        close.setAutoDefault(False)
        close.clicked.connect(self.accept)
        buttons.addWidget(close)
        layout.addLayout(buttons)
        self.refresh()

    def refresh(self) -> None:
        mask = self.controller.mask
        rules = self.controller.rules
        self._rules_table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            name_shown = f"permission-{row + 1}" if mask else rule.name
            values = [
                name_shown,
                rule.action,
                duration_label(rule.duration),
                str(rule.enabled),
                " ; ".join(
                    f"{op.type}:{op.operand}={('Hidden' if mask and _advanced_operand_hidden(op.operand) else op.data)}"
                    for op in flatten_operators(rule.operator)
                ),
                str(rule.precedence),
                format_rule_created(rule.created),
            ]
            for col, value in enumerate(values):
                self._rules_table.setItem(row, col, QtWidgets.QTableWidgetItem(value))
        self._rules_table.resizeColumnsToContents()

        snap = self.controller.snapshot
        conns = list(snap.connections) if snap is not None else []
        self._conns_table.setRowCount(len(conns))
        for row, view in enumerate(conns):
            who = []
            if not mask:
                if view.destination.owner:
                    who.append(view.destination.owner)
                if view.destination.country:
                    who.append(view.destination.country)
                if view.destination.ptr_state == "ok" and view.destination.ptr_text:
                    who.append(view.destination.ptr_text)
            else:
                who.append("Hidden")
            up_text, down_text, _speed_tip = connection_speed_texts(view)
            values = [
                view.app_name,
                (view.app_path if not mask else "Hidden") or view.proc_label,
                f"{view.proto} {view.state}",
                display_endpoint(view.local_host, view.local_port, mask),
                display_endpoint(view.remote_host, view.remote_port, mask),
                display_service(view, mask),
                up_text,
                down_text,
                " / ".join(who) if who else "Not available",
                view.direction,
            ]
            for col, value in enumerate(values):
                self._conns_table.setItem(row, col, QtWidgets.QTableWidgetItem(value))
        self._conns_table.resizeColumnsToContents()
        self._config_view.setPlainText(self.controller.status.get("config", "") or "(no daemon config received)")
