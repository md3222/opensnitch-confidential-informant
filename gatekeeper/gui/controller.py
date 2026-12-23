"""Qt-facing controller bridging the gRPC core and the netwatch sampler."""

from __future__ import annotations

import ipaddress
import logging
import re
import threading
from concurrent import futures
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Callable, Iterable

from PyQt5.QtCore import QObject, QSettings, QTimer, pyqtSignal

from ..netcommon import normalize_host
from ..proto_bridge import (
    ACTION_DENY,
    DURATION_ALWAYS,
    clone,
)
from ..rules import (
    ACTION_ALLOW,
    app_identifier_for_rule,
    build_rule,
    normalize_domain,
    normalize_protocol,
    permission_for_connection,
    rule_has_dest_constraint,
)
from ..services import (
    ALL_SERVICES,
    SERVICE_BY_KEY,
    build_service_block_rule,
    matching_service_rules,
    service_rule_description,
)
from ..daemon_server import GatekeeperService, OperationResult, PendingInfo
from .netwatch_model import ConnectionView, NetwatchWorker, Snapshot

LOG = logging.getLogger("gatekeeper.controller")


class CoreBridge(QObject):
    """Thread-safe bridge: gRPC threads emit events; receiver lives on GUI thread."""

    event = pyqtSignal(str, object)

    def emit_event(self, name: str, payload: object) -> None:
        self.event.emit(name, payload)


class _SnapshotBridge(QObject):
    snapshot = pyqtSignal(object)


class _AsyncBridge(QObject):
    finished = pyqtSignal(str, bool, object)


@dataclass
class PendingGroup:
    group_key: tuple
    entries: list
    tokens: list
    representative: PendingInfo
    count: int
    created: float

    @property
    def connection(self):
        return self.representative.connection


def _canonical_ip(value: object) -> str:
    raw = normalize_host(str(value or ""))
    if not raw:
        return ""
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return raw.casefold()
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _to_port(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def group_pending(entries: Iterable[PendingInfo]) -> list[PendingGroup]:
    grouped: dict[tuple, list[PendingInfo]] = {}
    for entry in entries:
        grouped.setdefault(entry.group_key, []).append(entry)
    groups: list[PendingGroup] = []
    for key, items in grouped.items():
        items.sort(key=lambda e: (e.created, e.token))
        rep = items[0]
        groups.append(
            PendingGroup(
                group_key=key,
                entries=items,
                tokens=[e.token for e in items],
                representative=rep,
                count=len(items),
                created=rep.created,
            )
        )
    groups.sort(key=lambda g: (g.created, g.tokens[0]))
    return groups


class GatekeeperController(QObject):
    snapshot_changed = pyqtSignal(object)
    pending_changed = pyqtSignal(object, object)
    rules_changed = pyqtSignal(object)
    status_changed = pyqtSignal(object)
    mask_changed = pyqtSignal(bool)
    alert_received = pyqtSignal(object, str)
    pending_confirmed = pyqtSignal(object)

    def __init__(
        self,
        service: GatekeeperService,
        bridge: CoreBridge,
        socket_uri: str,
        settings: QSettings | None = None,
        whois_enabled: bool = True,
        sample_interval: float = 1.0,
    ):
        super().__init__()
        self.service = service
        self._bridge = bridge
        self.socket_uri = socket_uri
        self.settings = settings or QSettings("Gatekeeper", "Gatekeeper")
        self._executor = futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="gatekeeper-ui"
        )
        self._async_bridge = _AsyncBridge()
        self._async_callbacks: dict[str, Callable[[OperationResult], None]] = {}
        self._async_seq = 0
        self._rule_mutation_lock = threading.Lock()
        self._async_bridge.finished.connect(self._on_async_finished)

        self._pending: list[PendingInfo] = self.service.pending_snapshot()
        self._missed = self.service.get_missed()
        self._rules = self.service.get_rules()
        self._status = self.service.primary_status()
        self._snapshot: Snapshot | None = None
        self._daemon_version = ""
        self._mask = bool(self.settings.value("privacy/mask", False, type=bool))
        self._shutting_down = False
        self._pending_refresh_scheduled = False

        self._snapshot_bridge = _SnapshotBridge()
        self._snapshot_bridge.snapshot.connect(self._on_snapshot)
        self.worker = NetwatchWorker(
            on_snapshot=self._snapshot_bridge.snapshot.emit,
            interval=sample_interval,
            whois_enabled=whois_enabled,
        )
        self._bridge.event.connect(self.on_core_event)

    # -- state accessors ---------------------------------------------------

    @property
    def pending(self) -> list[PendingInfo]:
        return list(self._pending)

    @property
    def missed(self) -> list:
        return list(self._missed)

    @property
    def rules(self) -> list:
        return list(self._rules)

    @property
    def status(self) -> dict:
        return dict(self._status)

    @property
    def snapshot(self) -> Snapshot | None:
        return self._snapshot

    @property
    def mask(self) -> bool:
        return self._mask

    @property
    def resolver(self):
        return self.worker.resolver

    @property
    def connected(self) -> bool:
        return bool(self._status.get("connected"))

    @property
    def protected(self) -> bool:
        return bool(self._status.get("protected"))

    def pending_groups(self) -> list[PendingGroup]:
        return group_pending(self._pending)

    def daemon_version(self) -> str:
        if self._daemon_version:
            return self._daemon_version
        # Node summary "version" is the node's kernel release on a real
        # OpenSnitch daemon; only treat it as a daemon version when it looks
        # like a short semantic version (mock/tests/custom nodes).
        status_version = str(self._status.get("version", "") or "").strip()
        if re.fullmatch(r"\d+(\.\d+){1,3}", status_version):
            return status_version
        return ""

    def service_configured(self) -> bool:
        return bool(self._status.get("subscribed"))

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self.worker.start()
        self.emit_all_state()

    def emit_all_state(self) -> None:
        self.status_changed.emit(self.status)
        self.rules_changed.emit(self.rules)
        self.pending_changed.emit(self.pending, self.missed)
        self.mask_changed.emit(self._mask)

    def shutdown(self) -> None:
        if self._shutting_down:
            return
        self._shutting_down = True
        self.worker.stop()
        for signal in (
            self._async_bridge.finished,
            self._snapshot_bridge.snapshot,
            self._bridge.event,
        ):
            try:
                signal.disconnect()
            except Exception:
                pass
        self._async_callbacks.clear()
        self._executor.shutdown(wait=False, cancel_futures=True)

    # -- events from core (may arrive on gRPC threads) ---------------------

    def _refresh_rules(self) -> None:
        self._rules = self.service.get_rules()
        self.rules_changed.emit(self.rules)

    def _refresh_status(self) -> None:
        self._status = self.service.primary_status()
        self.status_changed.emit(self._status)

    def _refresh_pending(self) -> None:
        self._pending = self.service.pending_snapshot()
        self._missed = self.service.get_missed()
        self.pending_changed.emit(self.pending, self.missed)

    def _schedule_pending_refresh(self) -> None:
        """Coalesce bursts of pending events (one per duplicate token) into a
        single UI refresh rather than rebuilding cards N times in one click."""
        if self._pending_refresh_scheduled or self._shutting_down:
            return
        self._pending_refresh_scheduled = True
        QTimer.singleShot(0, self._flush_pending_refresh)

    def _flush_pending_refresh(self) -> None:
        self._pending_refresh_scheduled = False
        if self._shutting_down:
            return
        try:
            self._refresh_pending()
        except Exception:
            LOG.exception("error refreshing pending decisions")

    def on_core_event(self, name: str, payload: object) -> None:
        if self._shutting_down:
            return
        try:
            if name == "node_subscribed":
                self._refresh_status()
                self._refresh_rules()
            elif name in ("node_online", "node_offline", "status_changed"):
                self._refresh_status()
            elif name == "rules_changed":
                # Re-reading from the service keeps multi-node handling
                # consistent instead of trusting a single peer payload.
                self._refresh_rules()
                self._refresh_status()
            elif name in ("pending_added", "pending_removed", "missed_changed"):
                self._schedule_pending_refresh()
            elif name == "pending_confirmed":
                if isinstance(payload, dict) and payload.get("rule") is not None:
                    self.pending_confirmed.emit(clone(payload["rule"]))
            elif name == "ping":
                if isinstance(payload, dict):
                    version = str(payload.get("daemon_version", "") or "")
                    if version:
                        self._daemon_version = version
            elif name == "alert":
                if isinstance(payload, dict):
                    alert = payload.get("alert")
                    atype = int(getattr(alert, "type", 2))
                    kind = "warning" if atype in (0, 1) else "info"
                    self.alert_received.emit(payload, kind)
        except Exception:
            LOG.exception("error handling core event %s", name)

    # -- privacy mask ------------------------------------------------------

    def set_mask(self, enabled: bool) -> None:
        enabled = bool(enabled)
        if enabled == self._mask:
            return
        self._mask = enabled
        self.settings.setValue("privacy/mask", enabled)
        self.settings.sync()
        self.mask_changed.emit(enabled)

    def toggle_mask(self) -> None:
        self.set_mask(not self._mask)

    # -- netwatch snapshot -------------------------------------------------

    def _on_snapshot(self, snap: Snapshot) -> None:
        if self._shutting_down:
            return
        self._snapshot = snap
        self.snapshot_changed.emit(snap)

    # -- status helpers ----------------------------------------------------

    def permission_status(self, view: ConnectionView) -> tuple[str, str]:
        """Return (label, kind) for a live connection row."""
        if view.is_inbound:
            return ("Receiving (info only)", "neutral")
        if not view.app_path:
            return ("Info only", "neutral")
        # Pending requests take visual priority over existing permissions.
        for info in self._pending:
            if info.peer and not info.peer.startswith("unix"):
                continue
            conn = info.connection
            if not self._same_connection(view, conn):
                continue
            return ("Waiting for you", "waiting")
        rule, action = permission_for_connection(self._rules, view.fields)
        if rule is not None:
            if action == ACTION_ALLOW:
                return ("Allowed", "allowed")
            return ("Blocked", "blocked")
        return ("No permission", "neutral")

    def _same_connection(self, view: ConnectionView, conn) -> bool:
        proc = str(getattr(conn, "process_path", "") or "")
        if proc and view.app_path and proc != view.app_path:
            return False
        dst_ip = _canonical_ip(getattr(conn, "dst_ip", "") or "")
        view_ip = _canonical_ip(getattr(view, "remote_host", "") or "")
        dst_host = normalize_domain(str(getattr(conn, "dst_host", "") or ""))
        view_dns = normalize_domain(str(getattr(view, "dst_host", "") or ""))
        dst_port = _to_port(getattr(conn, "dst_port", 0))
        view_port = _to_port(getattr(view, "remote_port", 0))
        protocol = normalize_protocol(getattr(conn, "protocol", "") or "")
        view_proto_raw = getattr(view, "proto", "") or ""
        if not view_proto_raw:
            view_fields = getattr(view, "fields", None)
            if view_fields and hasattr(view_fields, "get"):
                view_proto_raw = view_fields.get("protocol", "") or ""
        view_proto = normalize_protocol(view_proto_raw)

        ip_match = bool(dst_ip and view_ip and dst_ip == view_ip)
        if dst_ip and view_ip and not ip_match:
            return False
        if dst_port and view_port and dst_port != view_port:
            return False
        if protocol and view_proto and protocol != view_proto:
            return False
        if not ip_match:
            # Without an authoritative IP match (for example when the pending
            # request has no destination IP), fall back to conservative
            # hostname comparison.
            if dst_host:
                if view_dns:
                    if dst_host != view_dns:
                        return False
                elif dst_host != normalize_domain(view_ip):
                    return False
            elif dst_ip:
                # Pending request has an IP but the live row has no matching
                # IP to confirm it against.
                return False
            else:
                # No IP or hostname on the pending request: a bare port is not
                # enough to identify a live connection safely.
                return False
        # When both sides carry the same destination IP, IP + port + protocol
        # + process path are authoritative.  PTR names differ from DNS names
        # (or one side may not have a PTR yet), so hostname differences must
        # not reject the pending request.
        return bool(dst_ip or dst_host or dst_port)

    def pending_tokens_for_view(self, view: ConnectionView) -> list[int]:
        """Return pending AskRule tokens whose connection matches this row."""
        tokens: list[int] = []
        for info in self._pending:
            if info.peer and not info.peer.startswith("unix"):
                continue
            if self._same_connection(view, info.connection):
                tokens.append(int(info.token))
        return sorted(set(tokens))

    # -- pending decisions -------------------------------------------------

    def resolve_pending(
        self,
        tokens: Iterable[int],
        action: str,
        duration: str,
        scope: str = "app",
    ) -> OperationResult:
        # Core resolve only builds the rule and wakes AskRule threads; it
        # never blocks on gRPC, so it is safe on the GUI thread.
        try:
            res = self.service.resolve_pending(tokens, action, duration, scope=scope)
        except Exception as exc:
            LOG.exception("resolve_pending failed")
            return OperationResult(False, str(exc))
        if res.ok:
            # Remove the card/banner immediately; do not wait for the coalesced
            # timer or for the daemon RPC to finish returning.
            try:
                self._refresh_pending()
            except Exception:
                LOG.exception("error refreshing pending decisions")
        return res

    # -- async rule operations --------------------------------------------

    def _on_async_finished(self, key: str, ok: bool, payload: object) -> None:
        callback = self._async_callbacks.pop(key, None)
        if callback is None:
            return
        try:
            callback(payload)
        except Exception:
            LOG.exception("async rule callback failed")

    def _run_async(self, fn: Callable[[], OperationResult], callback) -> None:
        if self._shutting_down:
            return
        self._async_seq += 1
        key = f"op-{self._async_seq}"

        def work() -> None:
            try:
                result = fn()
            except Exception as exc:  # pragma: no cover - defensive
                LOG.exception("async rule operation failed")
                result = OperationResult(False, str(exc))
            try:
                self._async_bridge.finished.emit(key, bool(result.ok), result)
            except RuntimeError:
                pass

        if callback is not None:
            self._async_callbacks[key] = callback
        try:
            self._executor.submit(work)
        except RuntimeError:
            if callback is not None:
                self._async_callbacks.pop(key, None)
            LOG.debug("dropped async operation after shutdown")

    def add_rule_from_connection_async(
        self,
        connection_like,
        action: str,
        duration: str,
        scope: str = "app",
        callback: Callable[[OperationResult], None] | None = None,
    ) -> None:
        def fn() -> OperationResult:
            with self._rule_mutation_lock:
                existing = [r.name for r in self.service.get_rules()]
                try:
                    rule = build_rule(
                        connection_like,
                        action,
                        duration,
                        scope=scope,
                        existing_names=existing,
                    )
                except ValueError as exc:
                    return OperationResult(False, str(exc))
                return self.service.add_rule(rule)

        self._run_async(fn, callback)

    def edit_rule_async(self, rule, callback=None) -> None:
        def fn() -> OperationResult:
            with self._rule_mutation_lock:
                return self.service.edit_rule(clone(rule))

        self._run_async(fn, callback)

    def toggle_rule_async(self, rule_or_name, enabled: bool, callback=None) -> None:
        def fn() -> OperationResult:
            with self._rule_mutation_lock:
                return self.service.toggle_rule(rule_or_name, bool(enabled))

        self._run_async(fn, callback)

    def delete_rule_async(self, rule_or_name, callback=None) -> None:
        def fn() -> OperationResult:
            with self._rule_mutation_lock:
                return self.service.delete_rule(rule_or_name)

        self._run_async(fn, callback)

    def restore_rule_async(self, rule, callback=None) -> None:
        def fn() -> OperationResult:
            with self._rule_mutation_lock:
                return self.service.restore_rule(clone(rule))

        self._run_async(fn, callback)

    def set_interception_async(self, enabled: bool, callback=None) -> None:
        self._run_async(
            lambda: self.service.set_interception(bool(enabled)), callback
        )

    # -- major server block presets ---------------------------------------

    def blocked_service_keys(self) -> set[str]:
        """Return keys of currently enabled block-major-server permissions."""
        blocked: set[str] = set()
        rules = self._rules
        for service in ALL_SERVICES:
            if any(
                rule.enabled
                for rule in matching_service_rules(rules, service)
            ):
                blocked.add(service.key)
        return blocked

    def set_service_block_async(
        self, service_key: str, blocked: bool, callback=None
    ) -> None:
        """Create or remove visible, global deny rules for a service."""
        service = SERVICE_BY_KEY.get(str(service_key))
        if service is None:
            self._run_async(
                lambda: OperationResult(False, f"Unknown server preset: {service_key}"),
                callback,
            )
            return

        def fn() -> OperationResult:
            with self._rule_mutation_lock:
                rules = self.service.get_rules()
                matches = matching_service_rules(rules, service)
                if blocked:
                    active = [rule for rule in matches if rule.enabled]
                    if active:
                        return OperationResult(True, rule=clone(active[0]))
                    if matches:
                        existing = matches[0]
                        previous = clone(existing)
                        updated = clone(existing)
                        updated.enabled = True
                        updated.action = ACTION_DENY
                        updated.duration = DURATION_ALWAYS
                        updated.description = service_rule_description(service)
                        res = self.service.edit_rule(updated)
                        if res.ok:
                            res.previous_rule = previous
                            if res.rule is None:
                                res.rule = clone(updated)
                        return res
                    rule = build_service_block_rule(
                        service, existing_names=[r.name for r in rules]
                    )
                    res = self.service.add_rule(rule)
                    if res.ok:
                        res.previous_rule = None
                        if res.rule is None:
                            res.rule = clone(rule)
                    return res

                active = [rule for rule in matches if rule.enabled]
                if not active:
                    return OperationResult(True, rule=None, previous_rule=None)
                deleted = []
                for rule in active:
                    res = self.service.delete_rule(rule.name)
                    if not res.ok:
                        # Roll back earlier deletions so a partial failure
                        # never leaves the preset half-removed.
                        for done_rule in reversed(deleted):
                            try:
                                self.service.restore_rule(done_rule)
                            except Exception:
                                LOG.exception("error restoring service rule %s", done_rule.name)
                        return res
                    full = getattr(res, "rule", None)
                    deleted.append(clone(full if full is not None else rule))
                result = OperationResult(
                    True, rule=clone(deleted[0]), previous_rule=None
                )
                try:
                    # Extra metadata for callers that can undo all removed
                    # duplicate blocks; result.rule keeps the deterministic
                    # first rule for the existing single-undo callers.
                    result.deleted_rules = [clone(rule) for rule in deleted]
                except Exception:
                    pass
                return result

        self._run_async(fn, callback)

    # -- app master permission --------------------------------------------

    def _app_only_rules(self, app_identifier: str, rules=None) -> list:
        rules = self._rules if rules is None else rules
        ident = (app_identifier or "").strip()
        if not ident:
            return []
        out = []
        for rule in rules:
            if rule_has_dest_constraint(rule):
                continue
            rule_app = app_identifier_for_rule(rule)
            if rule_app == ident:
                out.append(rule)
        return out

    def _canonical_app_rule(self, rules: list):
        """Choose the newest enabled rule, else the newest app-only rule."""
        if not rules:
            return None
        enabled = [r for r in rules if r.enabled]
        pool = enabled or rules
        return max(pool, key=lambda r: (int(r.created), r.name))

    def app_permission_state(self, app_identifier: str) -> str:
        rules = self._app_only_rules(app_identifier)
        target = self._canonical_app_rule(rules)
        if target is not None and target.enabled:
            return "allowed" if target.action == ACTION_ALLOW else "blocked"
        return "waiting"

    def set_app_permission_async(
        self, app_identifier: str, state: str, callback=None
    ) -> None:
        """Master toggle: allowed / blocked (permanent app rule) or waiting."""

        def fn() -> OperationResult:
            if state not in ("allowed", "blocked", "waiting"):
                return OperationResult(False, f"Unknown permission state: {state}")
            with self._rule_mutation_lock:
                rules = self.service.get_rules()
                app_rules = self._app_only_rules(app_identifier, rules)
                if state == "waiting":
                    deleted = []
                    for rule in app_rules:
                        res = self.service.delete_rule(rule.name)
                        if not res.ok:
                            # Roll back partial deletion so we never leave the
                            # app half-configured.
                            for done_rule in reversed(deleted):
                                self.service.restore_rule(done_rule)
                            return res
                        deleted.append(clone(rule))
                    return OperationResult(
                        True,
                        rule=app_rules[0] if app_rules else None,
                        previous_rule=None,
                    )
                action = ACTION_ALLOW if state == "allowed" else "deny"
                target = self._canonical_app_rule(app_rules)
                if target is not None:
                    previous = clone(target)
                    updated = clone(target)
                    updated.action = action
                    updated.duration = DURATION_ALWAYS
                    updated.enabled = True
                    updated.description = ""
                    from ..rules import rule_sentence

                    updated.description = rule_sentence(updated)
                    res = self.service.edit_rule(updated)
                    if res.ok:
                        res.previous_rule = previous
                    return res
                pseudo = SimpleNamespace(
                    process_path=app_identifier,
                    process_args=[],
                    process_id=0,
                    dst_host="",
                    dst_ip="",
                    dst_port=0,
                    protocol="",
                )
                existing = [r.name for r in rules]
                rule = build_rule(
                    pseudo,
                    action,
                    DURATION_ALWAYS,
                    scope="app",
                    existing_names=existing,
                )
                res = self.service.add_rule(rule)
                if res.ok:
                    res.previous_rule = None
                return res

        self._run_async(fn, callback)
