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
    OPERAND_SOURCE_IP,
    OPERAND_SOURCE_NETWORK,
    OPERAND_SOURCE_PORT,
    OPERAND_USER_ID,
    RULE_TYPE_LIST,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    clone,
    ui_pb2,
)
from ..appident import any_version_pattern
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
# Shared helpers
# ---------------------------------------------------------------------------


def connection_identity(view) -> tuple:
    """Stable identity for a live connection across TCP state transitions.

    ``ConnectionView.key`` includes the TCP state, so ESTABLISHED -> FIN_WAIT
    produces a new key for the same socket.  Selection matching uses the
    endpoints plus process identity instead.
    """
    try:
        local_port = int(getattr(view, "local_port", 0) or 0)
    except (TypeError, ValueError):
        local_port = 0
    try:
        remote_port = int(getattr(view, "remote_port", 0) or 0)
    except (TypeError, ValueError):
        remote_port = 0
    return (
        str(getattr(view, "proto", "") or "").lower(),
        str(getattr(view, "local_host", "") or ""),
        local_port,
        str(getattr(view, "remote_host", "") or ""),
        remote_port,
        str(getattr(view, "app_path", "") or getattr(view, "proc_label", "") or ""),
    )


def preferred_context_view(views):
    """Pick a blockable outbound view for a group context menu.

    Group headers can contain inbound/listening rows as well as outbound ones.
    Context menus must pick a row that can actually be blocked rather than the
    arbitrary first row in the group.
    """
    items = list(views or [])
    if not items:
        return None
    predicates = (
        lambda v: (
            bool(getattr(v, "app_path", ""))
            and not getattr(v, "is_inbound", False)
            and not getattr(v, "is_listening", False)
            and str(getattr(v, "category", "") or "") == "outbound"
        ),
        lambda v: (
            bool(getattr(v, "app_path", ""))
            and not getattr(v, "is_inbound", False)
            and not getattr(v, "is_listening", False)
        ),
        lambda v: bool(getattr(v, "app_path", "")),
    )
    for predicate in predicates:
        for view in items:
            try:
                if predicate(view):
                    return view
            except Exception:
                continue
    return items[0]


def _is_activation_key(event) -> bool:
    return event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space)


def _is_context_menu_key(event) -> bool:
    if event.key() == Qt.Key_Menu:
        return True
    try:
        return event.key() == Qt.Key_F10 and bool(
            event.modifiers() & Qt.ShiftModifier
        )
    except Exception:
        return False


_APP_ICON_PIXMAP_CACHE: dict = {}


def cached_app_icon_pixmap(ident: str, args, size: int = 20):
    """Return a cached app icon pixmap keyed by identity + args + size."""
    ident = str(ident or "application-x-executable")
    arg_key = tuple(str(arg) for arg in (args or ()) if str(arg))
    size = int(size or 20)
    key = (ident, arg_key, size)
    pix = _APP_ICON_PIXMAP_CACHE.get(key)
    if pix is not None and not pix.isNull():
        return pix
    try:
        pix = app_icon(ident, list(arg_key), size).pixmap(size, size)
    except Exception:
        return None
    if pix is not None and not pix.isNull():
        if len(_APP_ICON_PIXMAP_CACHE) >= 512:
            _APP_ICON_PIXMAP_CACHE.clear()
        _APP_ICON_PIXMAP_CACHE[key] = pix
    return pix


# ---------------------------------------------------------------------------
# Formatting / masking helpers
# ---------------------------------------------------------------------------


def clear_icon_caches() -> None:
    """Drop cached app/theme/favicon pixmaps so refresh hooks repaint icons."""
    try:
        _APP_ICON_PIXMAP_CACHE.clear()
    except Exception:
        pass
    try:
        for attr in (
            "clear_cache",
            "clear_caches",
            "clear_pixmap_cache",
            "clear_pixmap_caches",
            "invalidate_cache",
        ):
            fn = getattr(favicons, attr, None)
            if callable(fn):
                try:
                    fn()
                except Exception:
                    pass
        for attr in ("_PIXMAP_CACHE", "_BADGE_CACHE"):
            cache = getattr(favicons, attr, None)
            if isinstance(cache, dict):
                try:
                    cache.clear()
                except Exception:
                    pass
    except Exception:
        pass


_SAFE_APP_FAMILIES = {
    "python": "Python",
    "java": "Java",
    "node": "Node",
    "electron": "Electron",
    "shell": "Shell",
}
_SCRIPT_EXT_RE = (
    ".py",
    ".pyw",
    ".jar",
    ".class",
    ".js",
    ".mjs",
    ".cjs",
    ".sh",
    ".bash",
    ".zsh",
    ".rb",
    ".pl",
    ".lua",
    ".exe",
)
_SAFE_SHELL_NAMES = frozenset(
    {"bash", "sh", "dash", "zsh", "ksh", "mksh", "ash", "fish", "yash"}
)


def _interpreter_family_for_path(path: str) -> str:
    base = str(path or "").replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    if not base:
        return ""
    if base.startswith("python"):
        return "Python"
    if base.startswith("java"):
        return "Java"
    if base.startswith("electron"):
        return "Electron"
    if base.startswith("node"):
        return "Node"
    if base in _SAFE_SHELL_NAMES:
        return "Shell"
    return ""


def masked_app_label(
    name,
    description: str = "",
    path: str = "",
    mask: bool = False,
) -> str:
    """Return a privacy-mask-safe app label.

    Interpreter identities such as ``Python — secret.py`` or descriptions like
    ``Python script: /home/user/secret.py`` contain script/JAR paths and
    basenames.  Under the mask keep only a safe runtime family (``Python``) or
    fall back to a generic hidden label, never the raw path/basename.
    """
    text = str(name or "").strip()
    if not mask:
        return text
    desc = str(description or "").strip()
    desc_low = desc.lower()
    family = _interpreter_family_for_path(path)
    if not family and " — " in text:
        head = text.split(" — ", 1)[0].strip()
        if head in _SAFE_APP_FAMILIES.values():
            family = head
    if not family:
        for key, value in _SAFE_APP_FAMILIES.items():
            if desc_low.startswith(key) or text.lower() == key:
                family = value
                break
    if not text:
        return family or "Hidden app"
    if "/" in text or "\\" in text:
        return family or "Hidden app"
    if " — " in text:
        head = text.split(" — ", 1)[0].strip()
        if head in _SAFE_APP_FAMILIES.values():
            return head
        return family or "Hidden app"
    if family and text.lower() != family.lower():
        # Under an interpreter runtime, any extra script/module/class name is
        # treated as potentially identifying; keep only the safe family.
        return family
    leaky_desc = (
        "/" in desc
        or "\\" in desc
        or desc_low.startswith(
            (
                "python script:",
                "python module:",
                "java archive application:",
                "java source file:",
                "java main class:",
                "node.js script:",
                "electron application:",
            )
        )
    )
    if leaky_desc:
        return family or "Hidden app"
    low = text.lower()
    if low.endswith(_SCRIPT_EXT_RE):
        return family or "Hidden app"
    return text


def masked_app_description(description: str, mask: bool) -> str:
    text = str(description or "")
    if not mask or not text:
        return text
    return "Hidden details"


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
    """True when an operand value can identify the process/user/endpoint."""
    op = str(operand or "")
    if op in DESTINATION_OPERANDS:
        return True
    if op in (
        OPERAND_PROCESS_COMMAND,
        OPERAND_PROCESS_PATH,
        OPERAND_PROCESS_ID,
        OPERAND_USER_ID,
        OPERAND_SOURCE_IP,
        OPERAND_SOURCE_PORT,
        OPERAND_SOURCE_NETWORK,
    ):
        return True
    return op.startswith("process.")


def unanswered_outcome_text(controller) -> str:
    """Plain words for what happens to a request nobody answers in time."""
    outcome = getattr(controller, "unanswered_outcome", "")
    if outcome in ("blocked", "allowed"):
        return outcome
    return "decided by OpenSnitch's default"


def format_time_left(deadline, controller, now: float | None = None) -> str:
    """Countdown to opensnitchd's own deadline, or "" when it is unknown."""
    if not isinstance(deadline, (int, float)):
        return ""
    now = time.time() if now is None else now
    left = max(0, int(deadline - now))
    return f"{unanswered_outcome_text(controller)} in {left // 60}:{left % 60:02d} if you don't answer"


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
    app = (
        "All apps"
        if is_global
        else masked_app_label(friendly_app_name(ident), "", ident, True)
    )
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
    if mask:
        rows = [
            ("App", "Hidden app"),
            ("Process path", "Hidden details"),
            ("Command", "Hidden details"),
            ("User", "Hidden details"),
            ("Direction", "Sending (outbound)"),
            ("Protocol", protocol.upper() or "Unknown"),
            ("Local endpoint", "Hidden destination"),
            ("Remote endpoint", "Hidden destination"),
            ("Website / host name", "Hidden destination"),
            ("Owner / location", display_whois(info, True)),
            ("ASN", "Hidden destination"),
            ("Connection purpose", "Hidden details"),
        ]
        return rows
    return [
        ("App", friendly_app_name(proc_path) if proc_path else "Background process"),
        ("Process path", proc_path or "Not available"),
        ("Command", " ".join(proc_args) or "Not available"),
        ("Process ID", str(getattr(connection, "process_id", 0) or "Unknown")),
        ("User", f"uid {getattr(connection, 'user_id', '')}"),
        ("Direction", "Sending (outbound)"),
        ("Protocol", protocol.upper() or "Unknown"),
        ("Local endpoint", local_ep),
        ("Remote endpoint", remote_ep),
        ("Website / host name", display_ptr(info, False) if dst_ip else dst_host),
        ("Owner / location", display_whois(info, False)),
        ("ASN", info.asn or "Not available"),
        ("Connection purpose", f"{label} — {purpose}"),
    ]


def _technical_details_for_view(view: ConnectionView, mask: bool) -> list[tuple[str, str]]:
    direction = view.direction
    if view.is_inbound and not direction.startswith("Info only"):
        direction = direction + " (info only)"
    if mask:
        return [
            (
                "App",
                masked_app_label(
                    view.app_name, view.app_description, view.app_path, True
                ),
            ),
            ("Process path", "Hidden details"),
            ("Command", "Hidden details"),
            ("User", "Hidden details"),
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
            ("Local endpoint", "Hidden destination"),
            ("Remote endpoint", "Hidden destination"),
            ("Website / host name", "Hidden destination"),
            ("Owner / location", "Hidden destination"),
            ("ASN", "Hidden destination"),
            ("Connection purpose", "Hidden details"),
        ]
    return [
        ("App", view.app_name),
        ("Process path", view.app_path or "Not visible (owned by another user)"),
        ("Command", view.process_command or "Not available"),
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
        ("Local endpoint", display_endpoint(view.local_host, view.local_port, False)),
        ("Remote endpoint", display_endpoint(view.remote_host, view.remote_port, False)),
        ("Website / host name", display_ptr(view.destination, False)),
        ("Owner / location", display_whois(view.destination, False)),
        ("ASN", view.destination.asn or "Not available"),
        ("Connection purpose", display_service(view, False)),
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
    if dst_ip:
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


def _with_version_note(text: str, app_path: str) -> str:
    """Lasting answers for apps with one file per version cover them all."""
    if text and any_version_pattern(app_path):
        return f"{text} Always allow and Block also cover future versions."
    return text


def _scope_detail_for_proto(scope: str, connection, mask: bool) -> str:
    return _with_version_note(
        _proto_scope_text(scope, connection, mask),
        str(getattr(connection, "process_path", "") or ""),
    )


def _proto_scope_text(scope: str, connection, mask: bool) -> str:
    app_path = str(getattr(connection, "process_path", "") or "")
    app_name = friendly_app_name(app_path) if app_path else "this app"
    if mask:
        app_name = (
            masked_app_label(app_name, "", app_path, True) if app_path else "this app"
        )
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
    return _with_version_note(
        _view_scope_text(scope, view, mask),
        view.app_path,
    )


def _view_scope_text(scope: str, view: ConnectionView, mask: bool) -> str:
    if scope == SCOPE_APP:
        app_name = (
            masked_app_label(
                view.app_name, view.app_description, view.app_path, True
            )
            if mask
            else view.app_name
        )
        return f"Any internet connection from {app_name}."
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

    def hide(self) -> None:
        """Hide the toast and drop its text/callback so nothing stale leaks."""
        try:
            self._timer.stop()
        except Exception:
            pass
        self._undo_callback = None
        try:
            self.undo_button.setVisible(False)
            self.undo_button.setText("Undo")
        except Exception:
            pass
        try:
            self.label.setText("")
        except Exception:
            pass
        super().hide()

    def clear(self) -> None:
        self.hide()

    def sanitize(self) -> None:
        self.hide()


# ---------------------------------------------------------------------------
# Pending prompt widgets
# ---------------------------------------------------------------------------


# A prompt turns red when OpenSnitch is about to stop waiting.
URGENT_SECONDS = 30


class PendingCard(QtWidgets.QFrame):
    """The one waiting request shown on Activity."""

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
        position: tuple[int, int] = (1, 1),
    ):
        super().__init__(parent)
        self._position = position
        self._hold_timer = None
        self.controller = controller
        self.group = group
        self.collapsed = bool(collapsed)
        self.mask = bool(mask)
        # "PromptCard" uses the theme's normal colors; "PendingCard" is red and
        # reserved for remote-access tools and prompts about to run out.
        self.setObjectName("PendingCard" if self.is_urgent() else "PromptCard")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Click anywhere on this alert to bring up Allow / Block")
        self._build()
        # Text labels should not swallow the click; buttons and combos keep
        # their own mouse handling.
        for label in self.findChildren(QtWidgets.QLabel):
            label.setAttribute(Qt.WA_TransparentForMouseEvents, True)

    # -- urgency, position and mis-click protection ------------------------

    def is_urgent(self, now: float | None = None) -> bool:
        path, _args, _info = self._app_details()
        if is_remote_access_identifier(path):
            return True
        deadline = getattr(self.group, "deadline", None)
        if deadline is None:
            return False
        now = time.time() if now is None else now
        return deadline - now <= URGENT_SECONDS

    def _sync_urgency(self, now: float | None = None) -> None:
        name = "PendingCard" if self.is_urgent(now) else "PromptCard"
        if self.objectName() == name:
            return
        self.setObjectName(name)
        # Descendant selectors depend on this name, so restyle children too.
        for widget in [self, *self.findChildren(QtWidgets.QWidget)]:
            widget.style().unpolish(widget)
            widget.style().polish(widget)

    def set_position(self, index: int, total: int) -> None:
        self._position = (index, total)
        label = getattr(self, "_position_label", None)
        if label is not None:
            label.setText(self._position_text())

    def _position_text(self) -> str:
        index, total = self._position
        return f"{index} of {total} waiting"

    def hold_buttons(self, ms: int) -> None:
        """Ignore answers briefly when this prompt replaced another one.

        Otherwise a double-click meant for the previous app could answer this
        one.
        """
        buttons = getattr(self, "_answer_buttons", [])
        for button in buttons:
            button.setEnabled(False)
        self._hold_timer = QtCore.QTimer(self)
        self._hold_timer.setSingleShot(True)
        self._hold_timer.timeout.connect(self._release_buttons)
        self._hold_timer.start(ms)

    def choices(self) -> dict | None:
        """What the user picked but has not answered with yet."""
        if not hasattr(self, "_details_btn"):
            return None
        return {
            "scope": self._scope_combo.currentData(),
            "duration": self._block_duration_combo.currentData(),
            "details": self._details_btn.isChecked(),
        }

    def restore_choices(self, choices: dict) -> bool:
        """Put the picks back after a rebuild. False if the scope is gone."""
        if not hasattr(self, "_details_btn"):
            return True
        self._details_btn.setChecked(bool(choices["details"]))
        index = self._block_duration_combo.findData(choices["duration"])
        if index >= 0:
            self._block_duration_combo.setCurrentIndex(index)
        index = self._scope_combo.findData(choices["scope"])
        if index >= 0:
            self._scope_combo.setCurrentIndex(index)
        return index >= 0

    def focus_skip(self) -> None:
        if hasattr(self, "_skip_btn"):
            self._skip_btn.setFocus(Qt.OtherFocusReason)

    def _release_buttons(self) -> None:
        for button in self._answer_buttons:
            button.setEnabled(True)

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

    def _destination_text(self, group=None, mask=None) -> str:
        group = self.group if group is None else group
        mask = self.mask if mask is None else mask
        conn = group.representative.connection
        if mask:
            return "Hidden destination"
        try:
            return self.controller.resolver.describe_connection(conn, False)
        except Exception:
            return str(getattr(conn, "dst_host", "") or getattr(conn, "dst_ip", "") or "Unknown destination")

    def _service_text(self, group=None, mask=None) -> str:
        group = self.group if group is None else group
        mask = self.mask if mask is None else mask
        if mask:
            return "Hidden details"
        conn = group.representative.connection
        proto = str(getattr(conn, "protocol", "") or "").lower()
        port = str(getattr(conn, "dst_port", 0) or "")
        _kind, label, purpose = netcommon.port_service(proto, port)
        return f"{label} — {purpose}" if purpose else label

    def detail_signature(self, group=None, mask=None) -> tuple:
        """Signature of data rendered into the card besides live counts."""
        group = self.group if group is None else group
        mask = self.mask if mask is None else mask
        conn = group.representative.connection
        path = str(getattr(conn, "process_path", "") or "")
        args = tuple(str(a) for a in (getattr(conn, "process_args", []) or []))
        if not path and args:
            path = args[0]
        info = app_info(path, list(args)) if path else app_info("", [])
        dest_fields = ()
        if not mask:
            resolver = getattr(self.controller, "resolver", None)
            dst_ip = str(getattr(conn, "dst_ip", "") or "")
            if resolver is not None and dst_ip:
                try:
                    entry = resolver.lookup(dst_ip)
                    dest_fields = (
                        str(getattr(entry, "owner", "") or ""),
                        str(getattr(entry, "country", "") or ""),
                        str(getattr(entry, "asn", "") or ""),
                        str(getattr(entry, "ptr_state", "") or ""),
                        str(getattr(entry, "ptr_text", "") or ""),
                        str(getattr(entry, "whois_state", "") or ""),
                        str(getattr(entry, "category", "") or ""),
                        str(getattr(entry, "category_label", "") or ""),
                        str(getattr(entry, "plain", "") or ""),
                    )
                except Exception:
                    dest_fields = ()
        try:
            details = tuple(
                _technical_details_for_proto(conn, self.controller, mask)
            )
        except Exception:
            details = ()
        return (
            getattr(group, "group_key", None),
            int(getattr(group.representative, "token", 0) or 0),
            float(getattr(group, "created", 0.0) or 0.0),
            bool(mask),
            path,
            args,
            info.name,
            info.description,
            int(getattr(conn, "process_id", 0) or 0),
            getattr(conn, "user_id", None),
            str(getattr(conn, "protocol", "") or ""),
            str(getattr(conn, "src_ip", "") or ""),
            getattr(conn, "src_port", 0),
            str(getattr(conn, "dst_ip", "") or ""),
            str(getattr(conn, "dst_host", "") or ""),
            getattr(conn, "dst_port", 0),
            dest_fields,
            self._destination_text(group, mask),
            self._service_text(group, mask),
            details,
        )

    def _on_scope_changed(self, _index: int) -> None:
        if not hasattr(self, "_scope_detail"):
            return
        scope = self._scope_combo.currentData() or SCOPE_APP
        self._scope_detail.setText(
            _scope_detail_for_proto(scope, self.connection, self.mask)
        )

    def _display_app_name(self, info, path) -> str:
        raw = info.name if path else "An app"
        if not path:
            return "An app"
        return masked_app_label(
            raw, getattr(info, "description", ""), path, self.mask
        )

    def _refresh_detail_labels(self) -> None:
        values = getattr(self, "_detail_values", None)
        if not values:
            return
        try:
            details = _technical_details_for_proto(
                self.connection, self.controller, self.mask
            )
        except Exception:
            return
        for label, value in details:
            widget = values.get(label)
            if widget is not None:
                try:
                    if widget.text() != value:
                        widget.setText(value)
                except RuntimeError:
                    pass

    def refresh_icons(self) -> None:
        """Recompute the app + destination badge pixmap (theme/favicon refresh)."""
        label = getattr(self, "_app_icon_label", None)
        if label is None:
            return
        path, args, _info = self._app_details()
        try:
            pix = favicons.app_badge_pixmap(
                app_icon(path, args, 34),
                size=34,
                mask=self.mask,
                badge=favicons.destination_pixmap_for_connection(
                    self.connection, self.controller, 19, self.mask
                ),
            )
            if pix is not None and not pix.isNull():
                label.setPixmap(pix)
        except Exception:
            pass

    def update_elapsed(self, now: float | None = None) -> None:
        now = time.time() if now is None else now
        self._sync_urgency(now)
        if hasattr(self, "_time_label"):
            deadline = getattr(self.group, "deadline", None)
            since = time.strftime("%H:%M:%S", time.localtime(self.group.created))
            tip = f"Waiting since {since}"
            left = format_time_left(deadline, self.controller, now)
            if left:
                seconds = max(0, int(deadline - now))
                text = f"{seconds // 60}:{seconds % 60:02d} left"
                tip += f" · {left}"
                total = max(1.0, deadline - self.group.created)
                self._time_bar.setValue(
                    int(1000 * max(0.0, min(1.0, (deadline - now) / total)))
                )
            else:
                text = f"Waiting since {since}"
            self._time_bar.setVisible(bool(left))
            if self._time_label.text() != text:
                self._time_label.setText(text)
            self._time_label.setToolTip(tip)
        if getattr(self, "_title_label", None) is not None:
            title = self._title_text()
            if self._title_label.text() != title:
                self._title_label.setText(title)
        if hasattr(self, "_service_label") and self._service_label is not None:
            service = self._service_text()
            if self._service_label.text() != service:
                self._service_label.setText(service)
        self._refresh_detail_labels()

    def update_details(self, group=None, mask=None, now: float | None = None) -> None:
        """Refresh enrichment/app identity in place without rebuilding the card."""
        if group is not None:
            self.group = group
        if mask is not None:
            self.mask = bool(mask)
        path, args, info = self._app_details()
        self._app_name = self._display_app_name(info, path)
        if getattr(self, "_title_label", None) is not None:
            title = self._title_text()
            if self._title_label.text() != title:
                self._title_label.setText(title)
            self._title_label.setAccessibleName(title)
        self.setAccessibleName(self._title_text())
        self.update_elapsed(now)
        if hasattr(self, "_scope_detail"):
            try:
                self._on_scope_changed(self._scope_combo.currentIndex())
            except Exception:
                pass
        self.refresh_icons()

    def _title_text(self) -> str:
        return self._title_text_for(self.group, self._app_name)

    def _title_text_for(self, group, app_name) -> str:
        if self.collapsed:
            return f"{app_name} — skipped, still waiting"
        dest = self._destination_text(group)
        if group.count > 1:
            return f"{app_name} has tried {group.count} times to connect to {dest}"
        return f"{app_name} wants to connect to {dest}"

    def update_group(self, group) -> None:
        """Refresh a pending card in place when retries/tokens change."""
        if group is None:
            return
        self.update_details(group)

    def _build(self) -> None:
        self.setFocusPolicy(Qt.StrongFocus)
        self.setProperty("keyboardFocusable", True)
        path, args, info = self._app_details()
        app_name = self._display_app_name(info, path)
        self._app_name = app_name
        conn = self.connection
        service = self._service_text()
        remote_tool = is_remote_access_identifier(path)
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(12, 10, 12, 10)
        outer.setSpacing(6)

        top = QtWidgets.QHBoxLayout()
        top.setSpacing(8)
        self._position_label = QtWidgets.QLabel(self._position_text())
        self._position_label.setObjectName("MutedLabel")
        top.addWidget(self._position_label)
        top.addStretch(1)
        self._time_label = QtWidgets.QLabel("")
        self._time_label.setObjectName("MutedLabel")
        top.addWidget(self._time_label)
        self._time_bar = QtWidgets.QProgressBar()
        self._time_bar.setObjectName("PromptTimeBar")
        self._time_bar.setRange(0, 1000)
        self._time_bar.setTextVisible(False)
        self._time_bar.setFixedSize(90, 6)
        top.addWidget(self._time_bar, 0, Qt.AlignVCenter)
        outer.addLayout(top)

        header = QtWidgets.QHBoxLayout()
        header.setSpacing(10)
        app_icon_label = QtWidgets.QLabel()
        self._app_icon_label = app_icon_label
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
        self.setAccessibleName(self._title_text())
        text_col.addWidget(title)
        service_label = QtWidgets.QLabel(service)
        service_label.setObjectName("MutedLabel")
        service_label.setWordWrap(True)
        self._service_label = service_label
        text_col.addWidget(service_label)
        if remote_tool:
            warn = make_badge("Remote access tool — choose carefully", "blocked")
            warn.setToolTip(
                "This app can provide remote access to this computer or tether "
                "connectivity. Gatekeeper will never approve it automatically."
            )
            text_col.addWidget(warn, 0, Qt.AlignLeft)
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

        # Answers (wrap on narrow windows)
        button_holder = QtWidgets.QWidget()
        button_row = FlowLayout(button_holder, 8, 6)
        allow_once = QtWidgets.QPushButton("Allow once")
        allow_once.setObjectName("PrimaryButton")
        allow_once.setToolTip("Let this connection through one time")
        always_allow = QtWidgets.QPushButton("Always allow")
        always_allow.setObjectName("SecondaryButton")
        always_allow.setToolTip("Remember this permission until you remove it")
        block = QtWidgets.QPushButton("Block")
        block.setObjectName("DangerButton" if self.is_urgent() else "SecondaryButton")
        block.setToolTip("Block this app; you can undo or remove this permission later")
        skip = QtWidgets.QPushButton("Skip ›")
        skip.setObjectName("GhostButton")
        skip.setToolTip("Look at the next one. This one keeps waiting; nothing is decided.")
        for btn in (allow_once, always_allow, block, skip):
            btn.setAutoDefault(False)
            btn.setDefault(False)
            btn.setFocusPolicy(Qt.TabFocus)
            btn.setMinimumHeight(32)
            btn.setMinimumWidth(0)
        self._answer_buttons = [allow_once, always_allow, block]
        self._skip_btn = skip
        for btn in self._answer_buttons:
            button_row.addWidget(btn)
        outer.addWidget(button_holder)

        # What the answer covers, and Skip
        scope_row = QtWidgets.QHBoxLayout()
        scope_row.setSpacing(8)
        scope_label = QtWidgets.QLabel("Applies to:")
        scope_label.setObjectName("MutedLabel")
        scope_row.addWidget(scope_label)
        self._scope_combo = QtWidgets.QComboBox()
        self._scope_combo.setSizeAdjustPolicy(QtWidgets.QComboBox.AdjustToContents)
        for label, scope in _scope_choices_for_proto(conn, self.mask):
            self._scope_combo.addItem(label, scope)
        scope_row.addWidget(self._scope_combo)
        whats_btn = QtWidgets.QPushButton("Details")
        whats_btn.setObjectName("LinkButton")
        whats_btn.setCheckable(True)
        whats_btn.setAutoDefault(False)
        self._details_btn = whats_btn
        scope_row.addWidget(whats_btn)
        scope_row.addStretch(1)
        scope_row.addWidget(skip)
        outer.addLayout(scope_row)
        self._scope_detail = QtWidgets.QLabel(
            _scope_detail_for_proto(SCOPE_APP, conn, self.mask)
        )
        self._scope_detail.setObjectName("MutedLabel")
        self._scope_detail.setWordWrap(True)
        self._scope_combo.currentIndexChanged.connect(self._on_scope_changed)
        outer.addWidget(self._scope_detail)

        def current_scope() -> str:
            return self._scope_combo.currentData() or SCOPE_APP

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
        skip.clicked.connect(lambda: self.park_toggled.emit(self.group.group_key))

        # Keyboard shortcuts only while focus is inside this card, to avoid
        # accidental global decisions.
        for sequence, handler in (
            ("A", allow_once.click),
            ("Shift+A", always_allow.click),
            ("B", block.click),
        ):
            sc = QtWidgets.QShortcut(QtGui.QKeySequence(sequence), self)
            sc.setContext(Qt.WidgetWithChildrenShortcut)
            sc.activated.connect(handler)

        self._details_widget = QtWidgets.QWidget()
        details_layout = QtWidgets.QVBoxLayout(self._details_widget)
        details_layout.setContentsMargins(0, 4, 0, 0)
        details_layout.setSpacing(2)
        block_row = QtWidgets.QHBoxLayout()
        block_label = QtWidgets.QLabel("Block for:")
        block_label.setObjectName("MutedLabel")
        block_row.addWidget(block_label)
        self._block_duration_combo = QtWidgets.QComboBox()
        self._block_duration_combo.addItem("Always (undoable)", DURATION_ALWAYS)
        self._block_duration_combo.addItem("While app is open", DURATION_UNTIL_RESTART)
        block_row.addWidget(self._block_duration_combo)
        block_row.addStretch(1)
        details_layout.addLayout(block_row)
        self._detail_values = {}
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
            self._detail_values[label] = val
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

    def keyPressEvent(self, event):
        if _is_activation_key(event):
            self.activated.emit()
            event.accept()
            return
        super().keyPressEvent(event)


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
        self.setAccessibleName("Allow or block this connection")

        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(8)

        header = QtWidgets.QHBoxLayout()
        header.setSpacing(10)
        alert_icon = QtWidgets.QLabel()
        alert_icon.setPixmap(icons.exclamation_pixmap(28))
        header.addWidget(alert_icon, 0, Qt.AlignTop)
        self._app_icon_label = QtWidgets.QLabel()
        header.addWidget(self._app_icon_label, 0, Qt.AlignTop)
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(2)
        self._title_label = QtWidgets.QLabel("")
        self._title_label.setObjectName("DecisionTitle")
        self._title_label.setWordWrap(True)
        text_col.addWidget(self._title_label)
        subtitle = QtWidgets.QLabel("A connection is waiting for your answer.")
        subtitle.setObjectName("MutedLabel")
        subtitle.setWordWrap(True)
        text_col.addWidget(subtitle)
        self._remote_badge = make_badge(
            "Remote access tool — choose carefully", "blocked"
        )
        self._remote_badge.setToolTip(
            "This app can provide remote access to this computer or tether "
            "connectivity. Gatekeeper will never approve it automatically."
        )
        self._remote_badge.setVisible(False)
        warning_row = QtWidgets.QHBoxLayout()
        warning_row.setSpacing(6)
        warning_row.addWidget(self._remote_badge, 0, Qt.AlignLeft)
        warning_row.addStretch(1)
        text_col.addLayout(warning_row)
        header.addLayout(text_col, 1)
        outer.addLayout(header)

        summary = QtWidgets.QFrame()
        summary.setObjectName("DecisionSummary")
        summary_layout = QtWidgets.QVBoxLayout(summary)
        summary_layout.setContentsMargins(10, 8, 10, 8)
        summary_layout.setSpacing(3)
        self._dest_label = QtWidgets.QLabel("")
        self._dest_label.setObjectName("DecisionDestination")
        self._dest_label.setWordWrap(True)
        self._dest_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        dest_row = QtWidgets.QHBoxLayout()
        dest_row.setSpacing(8)
        self._dest_icon_label = QtWidgets.QLabel()
        self._dest_icon_label.setFixedSize(24, 24)
        dest_row.addWidget(self._dest_icon_label, 0, Qt.AlignTop)
        dest_row.addWidget(self._dest_label, 1)
        summary_layout.addLayout(dest_row)
        self._service_label = QtWidgets.QLabel("")
        self._service_label.setObjectName("MutedLabel")
        self._service_label.setWordWrap(True)
        summary_layout.addWidget(self._service_label)
        self._waiting_label = QtWidgets.QLabel("")
        self._waiting_label.setObjectName("MutedLabel")
        self._waiting_label.setWordWrap(True)
        summary_layout.addWidget(self._waiting_label)
        outer.addWidget(summary)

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
        scope_row.addWidget(self._scope_combo, 1)
        outer.addLayout(scope_row)
        self._scope_detail = QtWidgets.QLabel("")
        self._scope_detail.setObjectName("MutedLabel")
        self._scope_detail.setWordWrap(True)
        outer.addWidget(self._scope_detail)
        self._scope_combo.currentIndexChanged.connect(self._on_scope_changed)

        block_row = QtWidgets.QHBoxLayout()
        block_row.setSpacing(8)
        block_label = QtWidgets.QLabel("Block for:")
        block_label.setObjectName("MutedLabel")
        block_row.addWidget(block_label)
        self._block_duration_combo = QtWidgets.QComboBox()
        self._block_duration_combo.addItem("Always (undoable)", DURATION_ALWAYS)
        self._block_duration_combo.addItem("While app is open", DURATION_UNTIL_RESTART)
        self._block_duration_combo.setSizePolicy(
            QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
        )
        block_row.addWidget(self._block_duration_combo, 1)
        outer.addLayout(block_row)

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
            btn.setAccessibleName(btn.text())
            btn.setSizePolicy(
                QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Fixed
            )
        button_row.addWidget(self._allow_once)
        button_row.addWidget(self._always_allow)
        button_row.addWidget(self._block)
        outer.addLayout(button_row)

        bottom = QtWidgets.QHBoxLayout()
        note = QtWidgets.QLabel("Gatekeeper never chooses for you, but OpenSnitch stops waiting.")
        note.setObjectName("MutedLabel")
        note.setWordWrap(True)
        bottom.addWidget(note, 1)
        later = QtWidgets.QPushButton("Keep waiting")
        later.setObjectName("GhostButton")
        later.setAutoDefault(False)
        later.setAccessibleName("Keep waiting")
        later.setToolTip("Close this alert; the request keeps waiting until OpenSnitch's time limit")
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
            lambda: self._choose(
                "deny",
                self._block_duration_combo.currentData() or DURATION_ALWAYS,
            )
        )
        for sequence, handler in (
            ("A", self._allow_once.click),
            ("Shift+A", self._always_allow.click),
            ("B", self._block.click),
        ):
            shortcut = QtWidgets.QShortcut(QtGui.QKeySequence(sequence), self)
            shortcut.setContext(Qt.WidgetWithChildrenShortcut)
            shortcut.activated.connect(handler)
        self.setFocusPolicy(Qt.StrongFocus)
        self._refresh_dynamic(group, self.mask, initial=True)
        self._countdown_timer = QtCore.QTimer(self)
        self._countdown_timer.setInterval(1000)
        self._countdown_timer.timeout.connect(self._refresh_waiting_label)
        self._countdown_timer.start()
        self.setMinimumWidth(580)
        self.adjustSize()

    def _connection_parts(self, group):
        conn = group.representative.connection
        path = str(getattr(conn, "process_path", "") or "")
        args = list(getattr(conn, "process_args", []) or [])
        if not path and args:
            path = str(args[0])
        info = app_info(path, args) if path else app_info("", [])
        app_name = info.name if path else "Background process"
        return conn, path, args, info, app_name

    def _destination_text(self, conn, mask: bool) -> str:
        if mask:
            return "Hidden destination"
        try:
            return self.controller.resolver.describe_connection(conn, False)
        except Exception:
            return (
                str(getattr(conn, "dst_host", "") or "")
                or str(getattr(conn, "dst_ip", "") or "")
                or "Unknown destination"
            )

    def _service_text(self, conn, mask: bool) -> str:
        if mask:
            return "Hidden details"
        proto = str(getattr(conn, "protocol", "") or "").lower()
        port = str(getattr(conn, "dst_port", 0) or "")
        _kind, label, purpose = netcommon.port_service(proto, port)
        return f"{label} — {purpose}" if purpose else label

    def restore_choices(self, choices: dict) -> None:
        """Start from what was picked on the Activity card."""
        for combo, name in (
            (self._scope_combo, "scope"),
            (self._block_duration_combo, "duration"),
        ):
            index = combo.findData(choices[name])
            if index >= 0:
                combo.setCurrentIndex(index)

    def _refresh_waiting_label(self) -> None:
        text = self._waiting_text(self.group.created)
        left = format_time_left(
            getattr(self.group, "deadline", None), self.controller
        )
        text += f" · {left}" if left else " · waiting for your answer"
        if self._waiting_label.text() != text:
            self._waiting_label.setText(text)

    def _refresh_dynamic(self, group=None, mask=None, initial: bool = False) -> None:
        if group is not None:
            self.group = group
        if mask is not None:
            self.mask = bool(mask)
        group = self.group
        conn, path, args, info, app_name = self._connection_parts(group)
        self._app_name = masked_app_label(
            app_name if path else "Background process",
            getattr(info, "description", ""),
            path,
            self.mask,
        ) if path else "Background process"
        title = self._title_text(group.count)
        if self._title_label.text() != title:
            self._title_label.setText(title)
        self._title_label.setAccessibleName(title)
        dest_text = self._destination_text(conn, self.mask)
        dest_label = f"To: {dest_text}"
        if self._dest_label.text() != dest_label:
            self._dest_label.setText(dest_label)
        service_text = self._service_text(conn, self.mask)
        if self._service_label.text() != service_text:
            self._service_label.setText(service_text)
        self._refresh_waiting_label()
        try:
            base_icon = app_icon(
                path or "application-x-executable",
                args,
                40,
            )
            self._app_icon_label.setPixmap(
                favicons.app_badge_pixmap(
                    base_icon,
                    size=40,
                    mask=self.mask,
                    badge=favicons.destination_pixmap_for_connection(
                        conn, self.controller, 22, self.mask
                    ),
                )
            )
        except Exception:
            pass
        try:
            self._dest_icon_label.setPixmap(
                favicons.destination_pixmap_for_connection(
                    conn, self.controller, 24, self.mask
                )
            )
        except Exception:
            pass
        remote_tool = is_remote_access_identifier(path)
        if self._remote_badge.isHidden() != (not remote_tool):
            self._remote_badge.setVisible(bool(remote_tool))
        choices = _scope_choices_for_proto(conn, self.mask)
        current_choices = [
            (self._scope_combo.itemText(i), self._scope_combo.itemData(i))
            for i in range(self._scope_combo.count())
        ]
        if initial or current_choices != choices:
            previous_scope = (
                self._scope_combo.currentData()
                if self._scope_combo.count()
                else None
            )
            self._scope_combo.blockSignals(True)
            self._scope_combo.clear()
            for choice_label, scope in choices:
                self._scope_combo.addItem(choice_label, scope)
            if previous_scope is not None:
                index = self._scope_combo.findData(previous_scope)
                if index >= 0:
                    self._scope_combo.setCurrentIndex(index)
            self._scope_combo.blockSignals(False)
        self._on_scope_changed(self._scope_combo.currentIndex())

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
        return f"Waiting since {since}"

    def detail_signature(self, group=None, mask=None) -> tuple:
        group = self.group if group is None else group
        mask = self.mask if mask is None else bool(mask)
        conn, path, args, info, app_name = self._connection_parts(group)
        destination = getattr(conn, "dst_ip", "") or ""
        resolved = None
        if not mask and destination:
            try:
                entry = self.controller.resolver.lookup(destination)
                resolved = (
                    str(getattr(entry, "owner", "") or ""),
                    str(getattr(entry, "country", "") or ""),
                    str(getattr(entry, "asn", "") or ""),
                    str(getattr(entry, "ptr_state", "") or ""),
                    str(getattr(entry, "ptr_text", "") or ""),
                    str(getattr(entry, "whois_state", "") or ""),
                    str(getattr(entry, "plain", "") or ""),
                )
            except Exception:
                resolved = None
        return (
            getattr(group, "group_key", None),
            int(getattr(getattr(group, "representative", None), "token", 0) or 0),
            int(getattr(group, "count", 0) or 0),
            float(getattr(group, "created", 0.0) or 0.0),
            bool(mask),
            masked_app_label(
                app_name if path else "Background process",
                getattr(info, "description", ""),
                path,
                mask,
            ) if path else "Background process",
            self._destination_text(conn, mask),
            self._service_text(conn, mask),
            resolved,
        )

    def update_current(self, group=None, mask=None) -> None:
        """Refresh labels/icons/enrichment in place for the open dialog."""
        if group is not None:
            self.group = group
        if mask is not None:
            self.mask = bool(mask)
        self._refresh_dynamic(self.group, self.mask)
        if not self._busy:
            self._sync_buttons_for_group()
        if self.isVisible():
            self._fit_content()

    def refresh(self, group=None, mask=None) -> None:
        self.update_current(group, mask)

    def set_group(self, group, mask=None) -> None:
        """Refresh live tokens/count/representative/waiting time while open.

        A duplicate AskRule can be cancelled while another token with the same
        group_key remains; keeping the old token list made every button click
        fail with 'That request is no longer waiting'.  The representative can
        also change, and its WHOIS/PTR enrichment or mask state may update.
        """
        if group is None:
            return
        self._refresh_dynamic(group, self.mask if mask is None else bool(mask))
        if not self._busy:
            self._sync_buttons_for_group()

    def set_mask(self, mask: bool) -> None:
        self._refresh_dynamic(self.group, bool(mask))
        if self.isVisible():
            self._fit_content()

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
        self.title = QtWidgets.QLabel("Protection is off")
        self.title.setObjectName("DangerLabel")
        layout.addWidget(self.title)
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
            self.title.setText("Protection is off")
            self.body.setText(
                "Gatekeeper is not connected to OpenSnitch's protection service. "
                "Apps are not being checked right now."
            )
        elif not firewall_running:
            self.title.setText("Protection is bypassed — not checking")
            self.body.setText(
                "OpenSnitch's protection service is connected, but interception is paused. "
                "Apps are not being checked right now."
            )
        else:
            self.title.setText("Protection is on")
            self.body.setText(
                "OpenSnitch's protection service is connected and checking "
                "outgoing connections."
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
        self.setFocusPolicy(Qt.StrongFocus)
        self.setProperty("keyboardFocusable", True)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(7)
        first = self.views[0]
        self._first_icon_ident = first.app_path or first.app_name
        self._first_args = (
            first.process_command.split() if first.process_command else []
        )
        self._first_icon_size = 28
        self._icon_label = QtWidgets.QLabel()
        layout.addWidget(self._icon_label, 0, Qt.AlignVCenter)
        self._refresh_icon()
        first_name = self._display_app_name(first, title, mask)
        self.setAccessibleName(f"{first_name} connections")
        chevron = QtWidgets.QLabel("▾" if expanded else "▸")
        chevron.setObjectName("TreeChevron")
        chevron.setFixedWidth(14)
        self._chevron_label = chevron
        layout.addWidget(chevron, 0, Qt.AlignVCenter)
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(1)
        top = QtWidgets.QHBoxLayout()
        top.setSpacing(6)
        app_label = QtWidgets.QLabel(first_name)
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

    @staticmethod
    def _display_app_name(view, title: str, mask: bool) -> str:
        if title:
            return str(title)
        return masked_app_label(
            getattr(view, "app_name", "") or "Background process",
            getattr(view, "app_description", ""),
            getattr(view, "app_path", ""),
            mask,
        )

    def _refresh_icon(self) -> None:
        if not self.views:
            return
        first = self.views[0]
        ident = first.app_path or first.app_name or "application-x-executable"
        args = first.process_command.split() if first.process_command else []
        self._first_icon_ident = ident
        self._first_args = args
        try:
            pix = favicons.app_badge_pixmap(
                app_icon(ident, args, 28),
                first,
                28,
                self.mask,
            )
        except Exception:
            return
        if pix is None or pix.isNull():
            return
        label = getattr(self, "_icon_label", None)
        if label is None:
            return
        try:
            current = label.pixmap()
            if current is not None and not current.isNull() and current.cacheKey() == pix.cacheKey():
                return
            label.setPixmap(pix)
        except Exception:
            pass

    def update_live(self, views) -> None:
        self.views = list(views)
        self._refresh_icon()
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
            name = self._display_app_name(first, title, self.mask)
            if self._app_label.text() != name:
                self._app_label.setText(name)
            self.setAccessibleName(f"{name} connections")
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
        self._refresh_icon()
        self.update_live(self.views)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.toggled.emit(self.group_key)
        super().mousePressEvent(event)

    def contextMenuEvent(self, event):
        view = preferred_context_view(self.views)
        if view is not None:
            self.context_requested.emit(view, event.globalPos())
        event.accept()

    def keyPressEvent(self, event):
        if _is_context_menu_key(event):
            view = preferred_context_view(self.views)
            if view is not None:
                self.context_requested.emit(
                    view, self.mapToGlobal(self.rect().center())
                )
            event.accept()
            return
        if _is_activation_key(event):
            self.toggled.emit(self.group_key)
            event.accept()
            return
        super().keyPressEvent(event)


class TreeSectionHeader(QtWidgets.QFrame):
    """Simple collapsible section header used to tuck system rows away."""

    toggled = pyqtSignal(bool)

    def __init__(self, title: str, count: int, expanded: bool = False, parent=None):
        super().__init__(parent)
        self.expanded = bool(expanded)
        self._title = str(title or "")
        self.setObjectName("AppTreeHeader")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip("Click to show or hide this section")
        self.setFocusPolicy(Qt.StrongFocus)
        self.setProperty("keyboardFocusable", True)
        self.setAccessibleName(f"{self._title} — show or hide section")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(10, 5, 10, 5)
        layout.setSpacing(7)
        self._chevron_label = QtWidgets.QLabel("▾" if self.expanded else "▸")
        self._chevron_label.setObjectName("TreeChevron")
        self._chevron_label.setFixedWidth(14)
        layout.addWidget(self._chevron_label, 0, Qt.AlignVCenter)
        label = QtWidgets.QLabel(title)
        label.setObjectName("RowTitle")
        layout.addWidget(label)
        layout.addWidget(make_badge(f"{count} item" + ("s" if count != 1 else ""), "neutral"))
        layout.addStretch(1)
        for lbl in self.findChildren(QtWidgets.QLabel):
            lbl.setAttribute(Qt.WA_TransparentForMouseEvents, True)

    def set_expanded(self, expanded: bool) -> None:
        expanded = bool(expanded)
        if self.expanded == expanded:
            return
        self.expanded = expanded
        if hasattr(self, "_chevron_label"):
            self._chevron_label.setText("▾" if expanded else "▸")

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.toggled.emit(not self.expanded)
        super().mousePressEvent(event)

    def keyPressEvent(self, event):
        if _is_activation_key(event):
            self.toggled.emit(not self.expanded)
            event.accept()
            return
        super().keyPressEvent(event)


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
        self.mask = bool(mask)
        self.setObjectName("ConnectionRow")
        self.setCursor(Qt.PointingHandCursor)
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setProperty("keyboardFocusable", True)
        self.setProperty("selected", False)
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(9, 5, 9, 5)
        layout.setSpacing(8)
        self._show_app = bool(show_app)
        self._app_label = None
        icon_label = QtWidgets.QLabel()
        if not show_app:
            icon_label.setFixedSize(21, 21)
        layout.addWidget(icon_label, 0, Qt.AlignVCenter)
        self._icon_label = icon_label
        self._refresh_icon()
        text_col = QtWidgets.QVBoxLayout()
        text_col.setSpacing(1)
        top = QtWidgets.QHBoxLayout()
        if show_app:
            app_label = QtWidgets.QLabel(
                masked_app_label(
                    view.app_name or "Background process",
                    getattr(view, "app_description", ""),
                    getattr(view, "app_path", ""),
                    mask,
                )
            )
            app_label.setObjectName("RowTitle")
            top.addWidget(app_label)
            self._app_label = app_label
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
        self.set_selected(bool(selected))
        self._update_accessible_name()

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

    def _refresh_icon(self) -> None:
        label = getattr(self, "_icon_label", None)
        view = self.view
        if label is None or view is None:
            return
        try:
            if self._show_app:
                pix = favicons.app_badge_pixmap(
                    app_icon(
                        view.app_path or view.app_name or "application-x-executable",
                        view.process_command.split() if view.process_command else [],
                        30,
                    ),
                    view,
                    30,
                    self.mask,
                )
            else:
                pix = favicons.destination_pixmap_for_view(view, 21, self.mask)
        except Exception:
            return
        if pix is None or pix.isNull():
            return
        try:
            current = label.pixmap()
            if current is not None and not current.isNull() and current.cacheKey() == pix.cacheKey():
                return
            label.setPixmap(pix)
        except Exception:
            pass

    def _update_accessible_name(self) -> None:
        view = self.view
        dest = display_destination(view, self.mask)
        service = display_service(view, self.mask)
        app_name = masked_app_label(
            view.app_name or "Background process",
            getattr(view, "app_description", ""),
            getattr(view, "app_path", ""),
            self.mask,
        )
        self.setAccessibleName(f"{app_name} — {dest} · {service}")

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
        self._refresh_icon()
        if self._app_label is not None:
            app_name = masked_app_label(
                view.app_name or "Background process",
                getattr(view, "app_description", ""),
                getattr(view, "app_path", ""),
                self.mask,
            )
            if self._app_label.text() != app_name:
                self._app_label.setText(app_name)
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
        self._update_accessible_name()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.view)
        super().mousePressEvent(event)

    def contextMenuEvent(self, event):
        self.context_requested.emit(self.view, event.globalPos())
        event.accept()

    def keyPressEvent(self, event):
        if _is_context_menu_key(event):
            self.context_requested.emit(
                self.view, self.mapToGlobal(self.rect().center())
            )
            event.accept()
            return
        if _is_activation_key(event):
            self.clicked.emit(self.view)
            event.accept()
            return
        super().keyPressEvent(event)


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
        self._compact = False
        self.setObjectName("NetworkRow")
        self.setCursor(Qt.PointingHandCursor)
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setProperty("selected", bool(selected))
        self.setContextMenuPolicy(Qt.DefaultContextMenu)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setProperty("keyboardFocusable", True)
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
            pix = cached_app_icon_pixmap(
                view.app_path or view.app_name or "application-x-executable",
                args,
                20,
            )
            if pix is not None and not pix.isNull():
                self._icon_label.setPixmap(pix)
        except Exception:
            pass
        app_name = view.app_name or "Background process"
        safe_app_name = masked_app_label(
            app_name,
            getattr(view, "app_description", ""),
            getattr(view, "app_path", ""),
            mask,
        )
        self._set_text(
            self._name_label,
            safe_app_name if mask else app_name,
            safe_app_name if mask else (view.app_path or view.process_command or app_name),
        )
        if mask:
            pid_text = "Hidden details"
        else:
            pid_text = f"pid {view.process_pid}" if view.process_pid else "pid ?"
            if view.process_user:
                pid_text += f" · {view.process_user}"
        self._set_text(self._pid_label, pid_text, pid_text)
        local_text = _network_endpoint(view.local_host, view.local_port, mask)
        remote_text = _network_endpoint(view.remote_host, view.remote_port, mask)
        self._set_text(
            self._local_label,
            local_text,
            "Hidden destination" if mask else f"Local {view.local_host}:{view.local_port}",
        )
        self._set_text(
            self._remote_label,
            remote_text,
            "Hidden destination" if mask else f"Remote {view.remote_host}:{view.remote_port}",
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
        if mask:
            accessible = f"{safe_app_name} — hidden destination"
        else:
            accessible = f"{app_name} — {local_text} → {remote_text}"
        self.setAccessibleName(accessible)

    def set_compact(self, compact: bool) -> None:
        compact = bool(compact)
        self._compact = compact
        for label in (self._owner_label, self._state_label):
            if label.isHidden() != compact:
                label.setVisible(not compact)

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

    def keyPressEvent(self, event):
        if _is_context_menu_key(event):
            self.context_requested.emit(
                self.key, self.mapToGlobal(self.rect().center())
            )
            event.accept()
            return
        if _is_activation_key(event):
            self.clicked.emit(self.key)
            event.accept()
            return
        super().keyPressEvent(event)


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
        self._compact = False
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
        self._live_labels = {}
        try:
            clear_layout(self._content)
        except Exception:
            pass
        self.closed.emit()

    def refresh_theme(self) -> None:
        if self.view is not None:
            try:
                self.set_view(self.view, self.mask)
            except Exception:
                pass

    def refresh_favicons(self) -> None:
        self.refresh_theme()

    def refresh(self) -> None:
        self.refresh_theme()

    def set_compact(self, compact: bool) -> None:
        compact = bool(compact)
        self._compact = compact
        if compact:
            self.setMinimumWidth(300)
            self.setMaximumWidth(320)
        else:
            self.setMinimumWidth(360)
            self.setMaximumWidth(430)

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
        safe_name = masked_app_label(
            view.app_name or "Background process",
            getattr(view, "app_description", ""),
            getattr(view, "app_path", ""),
            mask,
        )
        name = QtWidgets.QLabel(safe_name or "Background process")
        name.setObjectName("DrawerTitle")
        name.setWordWrap(True)
        col.addWidget(name)
        if view.app_description:
            desc = QtWidgets.QLabel(
                "Hidden details" if mask else view.app_description
            )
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
        if mask:
            process_value = "Hidden details"
            process_path_value = "Hidden details"
        else:
            process_value = (
                f"{view.app_name or 'Background process'} · "
                f"pid {view.process_pid or '?'}"
            )
            process_path_value = view.app_path or "Not visible (owned by another user)"
        rows = [
            ("Process", process_value),
            ("User", "Hidden details" if mask else (view.process_user or "Unknown")),
            ("Process path", process_path_value),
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
        self._busy = False
        self._busy_key = None
        self._action_buttons = []
        self._detail_values = {}
        try:
            clear_layout(self._content)
        except Exception:
            pass
        self.closed.emit()

    def refresh_theme(self) -> None:
        if self.view is not None:
            try:
                self.set_connection(self.view)
            except Exception:
                pass

    def refresh_favicons(self) -> None:
        self.refresh_theme()

    def refresh(self) -> None:
        self.refresh_theme()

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
        raw_name = info.name if view.app_path else view.app_name
        safe_name = masked_app_label(
            raw_name or "Background process",
            getattr(view, "app_description", ""),
            getattr(view, "app_path", ""),
            mask,
        )
        name = QtWidgets.QLabel(safe_name or "Background process")
        name.setObjectName("DrawerTitle")
        name.setWordWrap(True)
        name_col.addWidget(name)
        if view.app_description:
            desc = QtWidgets.QLabel(
                "Hidden details" if mask else view.app_description
            )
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


class CompactChip(QtWidgets.QPushButton):
    """Small toggle chip that reserves room for its bold checked text.

    The stylesheet switches ``#CompactChip:checked`` to bold, but Qt computes
    the default button hint from regular font metrics.  Include the wider bold
    metrics (plus focus-border headroom) so labels never clip when checked.
    """

    _HORIZONTAL_CHROME_FALLBACK = 18
    _FOCUS_HEADROOM = 4

    def _required_width(self) -> int:
        base_hint = QtWidgets.QPushButton.sizeHint(self)
        current = QtGui.QFont(self.font())
        normal_advance = QtGui.QFontMetrics(current).horizontalAdvance(self.text())
        checked = QtGui.QFont(current)
        checked.setBold(True)
        bold_advance = QtGui.QFontMetrics(checked).horizontalAdvance(self.text())
        chrome = max(
            base_hint.width() - normal_advance, self._HORIZONTAL_CHROME_FALLBACK
        )
        return bold_advance + chrome + self._FOCUS_HEADROOM

    def sizeHint(self):
        hint = QtWidgets.QPushButton.sizeHint(self)
        return QtCore.QSize(max(hint.width(), self._required_width()), hint.height())

    def minimumSizeHint(self):
        hint = QtWidgets.QPushButton.minimumSizeHint(self)
        return QtCore.QSize(max(hint.width(), self._required_width()), hint.height())

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() in (QtCore.QEvent.FontChange, QtCore.QEvent.StyleChange):
            self.updateGeometry()


class AppCard(QtWidgets.QFrame):
    clicked = pyqtSignal(object)
    master_requested = pyqtSignal(str, str)
    expand_toggled = pyqtSignal(str)

    def __init__(
        self,
        app_data: dict,
        expanded: bool = False,
        parent=None,
        mask: bool | None = None,
    ):
        super().__init__(parent)
        self.app_data = app_data
        self.expanded = bool(expanded)
        self.mask = (
            bool(app_data.get("mask", False)) if mask is None else bool(mask)
        )
        self.setObjectName("AppCard")
        self.setFrameShape(QtWidgets.QFrame.NoFrame)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setProperty("keyboardFocusable", True)
        self.setMinimumWidth(0)
        self.setSizePolicy(
            QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Preferred
        )
        layout = QtWidgets.QVBoxLayout(self)
        layout.setContentsMargins(6, 1, 6, 1)
        layout.setSpacing(0)
        top_row = QtWidgets.QHBoxLayout()
        top_row.setSpacing(8)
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
        self.expand_button.setAccessibleName(
            "Hide details" if self.expanded else "Show details"
        )
        if has_children:
            self.expand_button.clicked.connect(
                lambda: self.expand_toggled.emit(str(app_data.get("key", "")))
            )
        else:
            self.expand_button.setEnabled(False)
            self.expand_button.setVisible(False)
        top_row.addWidget(self.expand_button, 0, Qt.AlignVCenter)
        icon_label = QtWidgets.QLabel()
        self._icon_label = icon_label
        top_row.addWidget(icon_label, 0, Qt.AlignVCenter)

        self._name_label = ElidedLabel("")
        self._name_label.setObjectName("CardTitle")
        self._name_label.set_full_text(self._display_name(app_data))
        top_row.addWidget(self._name_label, 1)
        subtitle_bits = self._subtitle_text(app_data)
        subtitle = ElidedLabel("")
        subtitle.setObjectName("MutedLabel")
        subtitle.set_full_text(" · ".join(subtitle_bits))
        self._subtitle_label = subtitle
        description = app_data.get("description") or ""
        tooltip = "Hidden details" if self.mask and description else (
            description or " · ".join(subtitle_bits)
        )
        subtitle.setToolTip(tooltip)
        top_row.addWidget(subtitle, 1)
        badge_text, kind = self._badge_info(app_data)
        self._badge_label = make_badge(badge_text, kind)
        self._badge_label.setVisible(self._shows_badge(app_data))
        top_row.addWidget(self._badge_label, 0, Qt.AlignVCenter)
        layout.addLayout(top_row)
        self.refresh_icons()

        identifier = app_data.get("identifier", "")
        if identifier:
            choices = QtWidgets.QFrame()
            choices.setObjectName("SegmentControl")
            choices.setMinimumWidth(0)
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
                btn = CompactChip(label)
                btn.setObjectName("CompactChip")
                btn.setCheckable(True)
                btn.setToolTip(tip)
                btn.setAccessibleName(
                    f"{label} — {self._display_name(app_data) or 'app'}"
                )
                btn.setAutoDefault(False)
                btn.setCursor(Qt.PointingHandCursor)
                btn.setMinimumHeight(23)
                btn.setMinimumWidth(0)
                btn.setSizePolicy(
                    QtWidgets.QSizePolicy.MinimumExpanding,
                    QtWidgets.QSizePolicy.Fixed,
                )
                btn.clicked.connect(
                    lambda _checked=False, v=value: self._on_choice_clicked(v)
                )
                self._button_group.addButton(btn)
                choices_layout.addWidget(btn)
                self._buttons[value] = btn
            self._sync_buttons()
            top_row.addWidget(choices, 0, Qt.AlignVCenter)
            self._choices_frame = choices
        else:
            self._buttons = {}
            self._button_group = None
            self._choices_frame = None
        self._update_accessible_name()

    def _display_name(self, app_data=None) -> str:
        data = self.app_data if app_data is None else app_data
        if data is self.app_data:
            mask = bool(getattr(self, "mask", False))
        else:
            mask = bool(data.get("mask", getattr(self, "mask", False)))
        return masked_app_label(
            data.get("name", ""),
            data.get("description", ""),
            data.get("identifier", "") or data.get("icon_ident", ""),
            mask,
        )

    def refresh_icons(self) -> None:
        label = getattr(self, "_icon_label", None)
        if label is None:
            return
        data = self.app_data
        try:
            pix = cached_app_icon_pixmap(
                data["icon_ident"], data.get("args", []), 28
            )
            if pix is None:
                pix = app_icon(
                    data["icon_ident"], data.get("args", []), 28
                ).pixmap(28, 28)
            if pix is not None and not pix.isNull():
                label.setPixmap(pix)
        except Exception:
            pass

    def _update_accessible_name(self) -> None:
        badge_text, _kind = self._badge_info(self.app_data)
        self.setAccessibleName(f"{self._display_name()} — {badge_text}")

    def set_expanded(self, expanded: bool) -> None:
        expanded = bool(expanded)
        self.expanded = expanded
        self.expand_button.setText("▾" if expanded else "▸")
        self.expand_button.setToolTip(
            "Hide details" if expanded else "Show connections and permissions"
        )
        self.expand_button.setAccessibleName(
            "Hide details" if expanded else "Show details"
        )

    @staticmethod
    def _badge_info(app_data: dict) -> tuple[str, str]:
        identifier = app_data.get("identifier", "")
        pending = int(app_data.get("pending_count", 0) or 0)
        if pending > 0:
            return "Waiting for you", "waiting"
        if not identifier:
            return "Info only", "neutral"
        state = app_data.get("state", "waiting")
        if state == "allowed":
            return "Allowed", "allowed"
        if state == "blocked":
            return "Blocked", "blocked"
        return "Ask me", "neutral"

    @staticmethod
    def _shows_badge(app_data: dict) -> bool:
        """The buttons already say Allowed, Blocked or Ask me."""
        return bool(app_data.get("pending_count")) or not app_data.get("identifier")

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
        if not subtitle_bits and not app_data.get("pending_count"):
            subtitle_bits.append("No connections")
        return subtitle_bits

    def update_data(self, app_data: dict) -> None:
        """Refresh badge/subtitle/segment state in place for stable app cards."""
        self.app_data = app_data
        self.mask = bool(app_data.get("mask", self.mask))
        name = self._display_name()
        if self._name_label.full_text() != name:
            self._name_label.set_full_text(name)
        badge_text, kind = self._badge_info(app_data)
        _update_badge(self._badge_label, badge_text, kind)
        self._badge_label.setVisible(self._shows_badge(app_data))
        subtitle_text = " · ".join(self._subtitle_text(app_data))
        if self._subtitle_label.full_text() != subtitle_text:
            self._subtitle_label.set_full_text(subtitle_text)
        description = app_data.get("description") or ""
        tooltip = "Hidden details" if self.mask and description else (
            description or subtitle_text
        )
        if self._subtitle_label.toolTip() != tooltip:
            self._subtitle_label.setToolTip(tooltip)
        for value, btn in self._buttons.items():
            label = btn.text()
            btn.setAccessibleName(f"{label} — {name or 'app'}")
        self.refresh_icons()
        self._sync_buttons()
        self._update_accessible_name()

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

    def keyPressEvent(self, event):
        if _is_activation_key(event):
            self.clicked.emit(self.app_data)
            event.accept()
            return
        super().keyPressEvent(event)


class AppDetailDrawer(QtWidgets.QFrame):
    closed = pyqtSignal()
    toggle_requested = pyqtSignal(object, bool)
    delete_requested = pyqtSignal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("InspectorDrawer")
        self.setMinimumWidth(390)
        self.setMaximumWidth(450)
        self._current_key = None
        self._live_labels = {}
        self._app_data = None
        self._mask = False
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
        self._current_key = None
        self._live_labels = {}
        self._app_data = None
        self._mask = False
        try:
            clear_layout(self._content)
        except Exception:
            pass
        self.closed.emit()

    def refresh_theme(self) -> None:
        if self._app_data is not None:
            try:
                self.set_app(self._app_data, self._mask)
            except Exception:
                pass

    def refresh_favicons(self) -> None:
        self.refresh_theme()

    def refresh(self) -> None:
        self.refresh_theme()

    def set_app(self, app_data: dict, mask: bool) -> None:
        self._app_data = app_data
        self._mask = bool(mask)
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
        safe_name = masked_app_label(
            app_data["name"],
            app_data.get("description", ""),
            ident or app_data.get("icon_ident", ""),
            bool(mask),
        )
        name = QtWidgets.QLabel(safe_name)
        name.setObjectName("DrawerTitle")
        col.addWidget(name)
        if app_data.get("description"):
            desc = QtWidgets.QLabel(
                "Hidden details" if mask else app_data["description"]
            )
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
            }.get(state, "Internet access: Asks you")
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


class EventRow(QtWidgets.QFrame):
    """One line in the waiting list or the block history."""

    action_requested = pyqtSignal()

    def __init__(self, icon, title: str, subtitle: str, action: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("EventRow")
        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(8, 4, 8, 4)
        layout.setSpacing(8)
        icon_label = QtWidgets.QLabel()
        icon_label.setPixmap(icon)
        layout.addWidget(icon_label)
        text = QtWidgets.QVBoxLayout()
        text.setSpacing(1)
        self.title_label = ElidedLabel("")
        self.title_label.setObjectName("CardTitle")
        self.title_label.set_full_text(title)
        text.addWidget(self.title_label)
        self.subtitle_label = ElidedLabel("")
        self.subtitle_label.setObjectName("MutedLabel")
        self.subtitle_label.set_full_text(subtitle)
        text.addWidget(self.subtitle_label)
        layout.addLayout(text, 1)
        self.action_button = None
        if action:
            self.action_button = QtWidgets.QPushButton(action)
            self.action_button.setObjectName("SecondaryButton")
            self.action_button.setAutoDefault(False)
            self.action_button.setAccessibleName(f"{action} — {title}")
            self.action_button.clicked.connect(self.action_requested.emit)
            layout.addWidget(self.action_button)
        self.setAccessibleName(f"{title}, {subtitle}")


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
        self.setMinimumHeight(86)
        self.setSizePolicy(
            QtWidgets.QSizePolicy.Expanding, QtWidgets.QSizePolicy.Minimum
        )
        name = str(theme_info.get("name", self.theme_id))
        desc = str(theme_info.get("description", ""))
        self.setAccessibleName(f"{name} theme")
        self.setToolTip(desc or name)

        layout = QtWidgets.QHBoxLayout(self)
        layout.setContentsMargins(7, 5, 8, 5)
        layout.setSpacing(8)

        preview = QtWidgets.QLabel()
        self._preview_label = preview
        self.preview_label = preview
        preview.setFixedSize(78, 46)
        preview.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.refresh_preview()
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
        desc_label.setMinimumWidth(0)
        desc_label.setSizePolicy(
            QtWidgets.QSizePolicy.Ignored, QtWidgets.QSizePolicy.Preferred
        )
        desc_label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        text_col.addWidget(desc_label)
        text_col.addStretch(1)
        layout.addLayout(text_col, 1)

    def refresh_preview(self) -> None:
        label = getattr(self, "preview_label", None) or getattr(
            self, "_preview_label", None
        )
        if label is None:
            return
        try:
            pm = theme.preview_pixmap(self.theme_id, 78, 46)
            if pm is not None and not pm.isNull():
                label.setPixmap(pm)
        except Exception:
            pass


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
            "New connections wait for your answer. Gatekeeper never chooses for "
            "you, but OpenSnitch stops waiting after about 2 minutes."
        )
        copy.setWordWrap(True)
        copy.setObjectName("InfoBox")
        layout.addWidget(copy)

        promise = QtWidgets.QLabel(
            "If nobody answers in time, OpenSnitch uses its own default action "
            "for that connection. Nothing is saved, and you are asked again the "
            "next time the app tries."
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
        mask = bool(getattr(self.controller, "mask", False))
        rules = list(getattr(self.controller, "rules", []) or [])
        self._rules_table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            name_shown = f"permission-{row + 1}" if mask else rule.name
            values = [
                name_shown,
                rule.action,
                duration_label(rule.duration),
                str(rule.enabled),
                " ; ".join(
                    f"{op.type}:{op.operand}={('Hidden details' if mask and _advanced_operand_hidden(op.operand) else op.data)}"
                    for op in flatten_operators(rule.operator)
                ),
                str(rule.precedence),
                format_rule_created(rule.created),
            ]
            for col, value in enumerate(values):
                self._rules_table.setItem(row, col, QtWidgets.QTableWidgetItem(value))
        self._rules_table.resizeColumnsToContents()

        try:
            snap = self.controller.snapshot
        except Exception:
            snap = None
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
                who.append("Hidden details")
            up_text, down_text, _speed_tip = connection_speed_texts(view)
            safe_app = masked_app_label(
                view.app_name or "Background process",
                getattr(view, "app_description", ""),
                getattr(view, "app_path", ""),
                mask,
            )
            values = [
                safe_app if mask else view.app_name,
                "Hidden details"
                if mask
                else ((view.app_path or view.proc_label)),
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
        status = getattr(self.controller, "status", None)
        status = status if isinstance(status, dict) else {}
        config_text = str(status.get("config", "") or "").strip()
        if mask:
            shown_config = (
                "Hidden while privacy mask is on"
                if config_text
                else "(no daemon config received)"
            )
        else:
            shown_config = config_text or "(no daemon config received)"
        self._config_view.setPlainText(shown_config)
