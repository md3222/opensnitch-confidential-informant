"""Qt-facing controller bridging the gRPC core and the netwatch sampler."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import shutil
import threading
import time
from concurrent import futures
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Callable, Iterable

from PyQt5.QtCore import QObject, QSettings, QTimer, pyqtSignal

from .. import autopolicy
from ..netcommon import strip_ip_zone
from ..proto_bridge import (
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    clone,
)
from ..rules import (
    ACTION_ALLOW,
    app_identifier_for_rule,
    build_rule,
    is_app_wide_rule,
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

_AUTO_LOG_LIMIT = 200
_AUTO_LEARNED_LIMIT = 200
_AUTO_TOKEN_SUPPRESS_LIMIT = 1000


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
    raw = strip_ip_zone(str(value or ""))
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
    auto_state_changed = pyqtSignal(object)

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
        self._lookup_helpers_inflight = False
        self._lookup_helpers_retry = False
        self._lookup_helpers_failed = False
        self._auto_config = self._load_auto_config()
        self._auto_learned: list[autopolicy.LearnedAllow] = self._load_auto_learned()
        self._auto_decisions: list[autopolicy.AutoRecord] = []
        self._auto_tokens: set[int] = set()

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
        self._ensure_lookup_helpers_async()
        self._apply_auto_policy()

    def emit_all_state(self) -> None:
        self.status_changed.emit(self.status)
        self.rules_changed.emit(self.rules)
        self.pending_changed.emit(self.pending, self.missed)
        self.mask_changed.emit(self._mask)
        self.auto_state_changed.emit(self.auto_state())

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

    @staticmethod
    def _pending_state_signature(pending, missed) -> tuple:
        """Stable signature for UI-visible pending/missed state.

        Token ids change only when an AskRule request actually enters or leaves
        the queue.  This lets automatic decisions resolve silently without
        broadcasting a no-op pending_changed event (which used to make every
        screen rebuild while normal traffic was auto-allowed).
        """
        pending_sig = tuple(
            (
                int(getattr(info, "token", 0) or 0),
                getattr(info, "group_key", None),
                float(getattr(info, "created", 0.0) or 0.0),
            )
            for info in pending
        )
        missed_sig = tuple(
            (
                int(getattr(item, "token", 0) or 0),
                float(getattr(item, "missed_at", 0.0) or 0.0),
                str(getattr(item, "reason", "") or ""),
                getattr(item, "group_key", None),
            )
            for item in missed
        )
        return (pending_sig, missed_sig)

    def _refresh_pending(self, force: bool = False) -> bool:
        pending = self.service.pending_snapshot()
        missed = self.service.get_missed()
        if (
            not force
            and self._pending_state_signature(pending, missed)
            == self._pending_state_signature(self._pending, self._missed)
        ):
            return False
        self._pending = pending
        self._missed = missed
        self.pending_changed.emit(self.pending, self.missed)
        return True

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
                self._ensure_lookup_helpers_async()
            elif name in ("node_online", "node_offline", "status_changed"):
                self._refresh_status()
            elif name == "rules_changed":
                # Re-reading from the service keeps multi-node handling
                # consistent instead of trusting a single peer payload.
                self._refresh_rules()
                self._refresh_status()
            elif name in ("pending_added",):
                self._apply_auto_policy()
                self._schedule_pending_refresh()
            elif name in ("pending_removed", "missed_changed"):
                self._schedule_pending_refresh()
            elif name == "pending_confirmed":
                if isinstance(payload, dict):
                    try:
                        token = int(payload.get("token", 0) or 0)
                    except (TypeError, ValueError, OverflowError):
                        token = 0
                    if token and token in self._auto_tokens:
                        # Auto-allowed requests are logged in the auto audit
                        # instead of the manual "Allowed once" toast.
                        self._auto_tokens.discard(token)
                    elif payload.get("rule") is not None:
                        self.pending_confirmed.emit(clone(payload["rule"]))
            elif name == "ping":
                if isinstance(payload, dict):
                    version = str(payload.get("daemon_version", "") or "").strip()
                    if version and version != self._daemon_version:
                        self._daemon_version = version
                        self._refresh_status()
            elif name == "alert":
                if isinstance(payload, dict):
                    alert = payload.get("alert")
                    atype = int(getattr(alert, "type", 2))
                    kind = "warning" if atype in (0, 1) else "info"
                    self.alert_received.emit(payload, kind)
        except Exception:
            LOG.exception("error handling core event %s", name)

    # -- Gatekeeper lookup helper allow rules ------------------------------

    def _lookup_helper_paths(self) -> list[tuple[str, str]]:
        """Executables Gatekeeper itself spawns for WHOIS/PTR enrichment."""
        if not getattr(getattr(self.worker, "resolver", None), "enabled", True):
            return []
        helpers: list[tuple[str, str]] = []
        whois = shutil.which("whois")
        if whois:
            helpers.append(
                (whois, "Gatekeeper can look up domain owners with WHOIS — Always")
            )
        getent = shutil.which("getent")
        if getent:
            helpers.append(
                (getent, "Gatekeeper can look up host names (reverse DNS) — Always")
            )
        return helpers

    def _ensure_lookup_helpers_async(self) -> None:
        """Auto-allow Gatekeeper's own WHOIS/PTR helper binaries.

        Other firewalls don't prompt for their own enrichment lookups. Each
        helper gets an ordinary, visible app-wide allow permission (never a
        hidden auto-decision) so OpenSnitch stops asking about whois/getent.
        """
        if self._shutting_down:
            return
        helpers = self._lookup_helper_paths()
        if not helpers:
            return
        if self._lookup_helpers_inflight:
            # A reconnect/subscribe event arrived while the add request was
            # in flight; replay once the current attempt finishes.
            self._lookup_helpers_retry = True
            return
        self._lookup_helpers_inflight = True
        self._lookup_helpers_retry = False

        def fn() -> OperationResult:
            failed = False
            try:
                rules = self.service.get_rules()
                existing = {
                    app_identifier_for_rule(r)
                    for r in self._app_only_rules_for_all(rules)
                }
                existing_names = [r.name for r in rules]
                for path, description in helpers:
                    if path in existing:
                        continue
                    pseudo = SimpleNamespace(
                        process_path=path,
                        process_args=[],
                        process_id=0,
                        dst_host="",
                        dst_ip="",
                        dst_port=0,
                        protocol="",
                    )
                    rule = build_rule(
                        pseudo,
                        ACTION_ALLOW,
                        DURATION_ALWAYS,
                        scope="app",
                        existing_names=existing_names,
                        description=description,
                    )
                    res = self.service.add_rule(rule)
                    if res.ok:
                        existing_names.append(rule.name)
                        existing.add(path)
                    else:
                        failed = True
                result = OperationResult(True)
                result.lookup_failed = failed
                return result
            finally:
                self._lookup_helpers_inflight = False

        def done(res) -> None:
            failed = bool(getattr(res, "lookup_failed", False))
            retry_after_failure = False
            if failed:
                # Retry once automatically (for example if the daemon was
                # reconnecting), but never spin forever on a failing service.
                retry_after_failure = not self._lookup_helpers_failed
                self._lookup_helpers_failed = True
            else:
                self._lookup_helpers_failed = False
            should_retry = self._lookup_helpers_retry or retry_after_failure
            self._lookup_helpers_retry = False
            if should_retry and not self._shutting_down:
                QTimer.singleShot(0, self._ensure_lookup_helpers_async)

        self._run_async(fn, done)

    @staticmethod
    def _app_only_rules_for_all(rules):
        return [
            r
            for r in rules
            if is_app_wide_rule(r) and app_identifier_for_rule(r)
        ]

    # -- optional automatic decisions --------------------------------------

    def _load_auto_config(self) -> autopolicy.AutoConfig:
        def flag(key: str, default: bool) -> bool:
            try:
                return bool(self.settings.value(key, default, type=bool))
            except Exception:
                return bool(default)

        return autopolicy.AutoConfig(
            enabled=flag("auto/enabled", False),
            allow_loopback=flag("auto/loopback", True),
            allow_standard_processes=flag("auto/standard_processes", True),
            learn=flag("auto/learn", False),
        )

    def _load_auto_learned(self) -> list[autopolicy.LearnedAllow]:
        try:
            raw = self.settings.value("auto/learned", "")
            if not raw:
                return []
            data = json.loads(raw if isinstance(raw, str) else str(raw))
        except Exception:
            return []
        if not isinstance(data, list):
            return []
        entries: list[autopolicy.LearnedAllow] = []
        seen: set = set()
        for item in data:
            entry = autopolicy.LearnedAllow.from_dict(item)
            if entry is None or entry.key in seen:
                continue
            seen.add(entry.key)
            entries.append(entry)
        entries.sort(key=lambda e: (e.added_at, e.app_key, e.destination))
        return entries[-_AUTO_LEARNED_LIMIT:]

    def _save_auto_learned(self) -> None:
        try:
            self.settings.setValue(
                "auto/learned",
                json.dumps(
                    [entry.to_dict() for entry in self._auto_learned],
                    separators=(",", ":"),
                ),
            )
            self.settings.sync()
        except Exception:
            LOG.exception("could not persist learned auto-allow entries")

    @property
    def auto_config(self) -> autopolicy.AutoConfig:
        return self._auto_config

    def auto_state(self) -> dict:
        return {
            "config": self._auto_config,
            "decisions": list(self._auto_decisions),
            "learned": list(self._auto_learned),
        }

    def auto_decisions(self) -> list[autopolicy.AutoRecord]:
        return list(self._auto_decisions)

    def learned_allows(self) -> list[autopolicy.LearnedAllow]:
        return list(self._auto_learned)

    def _emit_auto_state(self) -> None:
        if self._shutting_down:
            return
        try:
            self.auto_state_changed.emit(self.auto_state())
        except RuntimeError:
            pass

    def set_auto_config(
        self,
        *,
        enabled: bool | None = None,
        allow_loopback: bool | None = None,
        allow_standard_processes: bool | None = None,
        learn: bool | None = None,
    ) -> autopolicy.AutoConfig:
        """Persist and apply automatic-decision settings live."""
        current = self._auto_config
        updated = replace(
            current,
            enabled=current.enabled if enabled is None else bool(enabled),
            allow_loopback=(
                current.allow_loopback
                if allow_loopback is None
                else bool(allow_loopback)
            ),
            allow_standard_processes=(
                current.allow_standard_processes
                if allow_standard_processes is None
                else bool(allow_standard_processes)
            ),
            learn=current.learn if learn is None else bool(learn),
        )
        if updated == current:
            return current
        self._auto_config = updated
        try:
            self.settings.setValue("auto/enabled", bool(updated.enabled))
            self.settings.setValue("auto/loopback", bool(updated.allow_loopback))
            self.settings.setValue(
                "auto/standard_processes", bool(updated.allow_standard_processes)
            )
            self.settings.setValue("auto/learn", bool(updated.learn))
            self.settings.sync()
        except Exception:
            LOG.exception("could not persist automatic-decision settings")
        self._emit_auto_state()
        if updated.enabled:
            self._apply_auto_policy()
        return updated

    def clear_auto_decisions(self) -> None:
        if not self._auto_decisions:
            return
        self._auto_decisions.clear()
        self._emit_auto_state()

    def forget_learned(self, key=None) -> int:
        if not self._auto_learned:
            return 0
        if key is None:
            removed = len(self._auto_learned)
            self._auto_learned = []
        else:
            wanted = tuple(key)
            before = len(self._auto_learned)
            self._auto_learned = [
                entry for entry in self._auto_learned if entry.key != wanted
            ]
            removed = before - len(self._auto_learned)
        if removed:
            self._save_auto_learned()
            self._emit_auto_state()
        return removed

    def _learned_key_set(self) -> set:
        return {entry.key for entry in self._auto_learned}

    def _apply_auto_policy(self) -> int:
        """Answer qualifying pending requests with a one-time Allow.

        Runs only when the user has explicitly enabled automatic decisions.
        Returns the number of paused AskRule tokens allowed.  Never creates a
        persistent rule and never overrides an existing Block permission.
        """
        if self._shutting_down or not self._auto_config.enabled:
            return 0
        try:
            pending = self.service.pending_snapshot()
        except Exception:
            LOG.exception("could not read pending requests for auto policy")
            return 0
        if not pending:
            return 0
        try:
            rules = self.service.get_rules()
        except Exception:
            rules = []
        learned_keys = self._learned_key_set()
        resolved = 0
        for group in group_pending(pending):
            conn = group.representative.connection
            try:
                decision = autopolicy.evaluate_connection(
                    conn,
                    self._auto_config,
                    rules=rules,
                    learned_keys=learned_keys,
                )
            except Exception:
                LOG.exception("automatic decision evaluation failed")
                continue
            if decision is None:
                continue
            tokens = [int(token) for token in group.tokens]
            if not tokens:
                continue
            # Add to the suppression set before resolving: AskRule can wake
            # and emit pending_confirmed before resolve_pending() returns.
            for token in tokens:
                self._auto_tokens.add(token)
            while len(self._auto_tokens) > _AUTO_TOKEN_SUPPRESS_LIMIT:
                self._auto_tokens.pop()
            try:
                res = self.service.resolve_pending(
                    tokens, ACTION_ALLOW, DURATION_ONCE, scope="app"
                )
            except Exception:
                res = None
                LOG.exception("automatic allow failed for a pending group")
            if res is None or not getattr(res, "ok", False):
                for token in tokens:
                    self._auto_tokens.discard(token)
                continue
            record = autopolicy.AutoRecord(
                at=time.time(),
                token=int(group.representative.token),
                tokens=tuple(tokens),
                connection=clone(conn),
                code=decision.code,
                reason=decision.reason,
            )
            self._auto_decisions.append(record)
            if len(self._auto_decisions) > _AUTO_LOG_LIMIT:
                self._auto_decisions = self._auto_decisions[-_AUTO_LOG_LIMIT:]
            resolved += len(tokens)
            LOG.info(
                "auto-allowed %s -> %s (%s)",
                str(getattr(conn, "process_path", "") or "unknown app"),
                str(
                    getattr(conn, "dst_host", "")
                    or getattr(conn, "dst_ip", "")
                    or "destination"
                ),
                decision.code,
            )
        if resolved:
            try:
                self._refresh_pending()
            except Exception:
                LOG.exception("error refreshing pending decisions after auto allow")
            self._emit_auto_state()
        return resolved

    def _learn_candidates_for_tokens(self, tokens) -> list[autopolicy.LearnedAllow]:
        if not (self._auto_config.enabled and self._auto_config.learn):
            return []
        try:
            wanted = {int(token) for token in tokens}
        except (TypeError, ValueError, OverflowError):
            return []
        if not wanted:
            return []
        try:
            pending = self.service.pending_snapshot()
        except Exception:
            return []
        existing_keys = self._learned_key_set()
        seen: set = set()
        entries: list[autopolicy.LearnedAllow] = []
        for info in pending:
            try:
                token = int(info.token)
            except (TypeError, ValueError, OverflowError):
                continue
            if token not in wanted:
                continue
            conn = info.connection
            label = ""
            try:
                from .appinfo import app_info

                path = str(getattr(conn, "process_path", "") or "")
                args = list(getattr(conn, "process_args", []) or [])
                if path:
                    label = app_info(path, args).name
            except Exception:
                label = ""
            entry = autopolicy.learned_entry_for_connection(
                conn, app_label=label
            )
            if entry is None:
                continue
            if entry.key in existing_keys or entry.key in seen:
                continue
            seen.add(entry.key)
            entries.append(entry)
        return entries

    def _record_learned(self, entries: Iterable[autopolicy.LearnedAllow]) -> None:
        new_entries = list(entries)
        if not new_entries:
            return
        by_key = {entry.key: entry for entry in self._auto_learned}
        changed = False
        for entry in new_entries:
            if entry.key not in by_key:
                changed = True
            by_key[entry.key] = entry
        if not changed:
            return
        ordered = sorted(
            by_key.values(),
            key=lambda e: (e.added_at, e.app_key, e.destination),
        )
        if len(ordered) > _AUTO_LEARNED_LIMIT:
            ordered = ordered[-_AUTO_LEARNED_LIMIT:]
        self._auto_learned = ordered
        self._save_auto_learned()
        self._emit_auto_state()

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
        proc = str(getattr(conn, "process_path", "") or "").strip()
        view_app = str(getattr(view, "app_path", "") or "").strip()
        if proc != view_app and (proc or view_app):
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
        if dst_port and dst_port != view_port:
            # A pending request with a concrete port must never match a live
            # row whose port is unknown/zero (e.g. mis-parsed link-local row).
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

    def pending_group_tokens_for_view(self, view: ConnectionView) -> list[list[int]]:
        """Return matching pending tokens grouped by pending group_key.

        One live row can match several pending groups (for example one request
        with a DNS hostname and one without). The service resolves one group at
        a time, so callers need each group's tokens separately.
        """
        groups: dict[tuple, list[int]] = {}
        order: list[tuple] = []
        for info in self._pending:
            if info.peer and not info.peer.startswith("unix"):
                continue
            if self._same_connection(view, info.connection):
                key = getattr(info, "group_key", None)
                if key not in groups:
                    groups[key] = []
                    order.append(key)
                groups[key].append(int(info.token))
        return [sorted(set(groups[key])) for key in order]

    # -- pending decisions -------------------------------------------------

    def resolve_pending(
        self,
        tokens: Iterable[int],
        action: str,
        duration: str,
        scope: str = "app",
        ignore_stale: bool = False,
        learn: bool = True,
    ) -> OperationResult:
        # Core resolve only builds the rule and wakes AskRule threads; it
        # never blocks on gRPC, so it is safe on the GUI thread.
        token_list = list(tokens)
        learn_entries: list[autopolicy.LearnedAllow] = []
        if learn and action == ACTION_ALLOW and duration == DURATION_ONCE:
            try:
                learn_entries = self._learn_candidates_for_tokens(token_list)
            except Exception:
                LOG.exception("could not collect learned allow candidates")
        try:
            if ignore_stale:
                res = self.service.resolve_pending(
                    token_list, action, duration, scope=scope, ignore_stale=True
                )
            else:
                res = self.service.resolve_pending(
                    token_list, action, duration, scope=scope
                )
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
            if learn_entries:
                try:
                    self._record_learned(learn_entries)
                except Exception:
                    LOG.exception("could not record learned allow")
        return res

    def resolve_pending_groups(
        self,
        token_groups: Iterable[Iterable[int]],
        action: str,
        duration: str,
        scope: str = "app",
        ignore_stale: bool = False,
        learn: bool = True,
    ) -> OperationResult:
        """Resolve multiple matching pending groups with one shared rule."""
        groups_in = [list(group) for group in token_groups]
        learn_entries: list[autopolicy.LearnedAllow] = []
        if learn and action == ACTION_ALLOW and duration == DURATION_ONCE:
            try:
                seen: set = set()
                for group_tokens in groups_in:
                    for entry in self._learn_candidates_for_tokens(group_tokens):
                        if entry.key in seen:
                            continue
                        seen.add(entry.key)
                        learn_entries.append(entry)
            except Exception:
                LOG.exception("could not collect learned allow candidates")
        fn = getattr(self.service, "resolve_pending_groups", None)
        try:
            if callable(fn):
                res = fn(
                    groups_in,
                    action,
                    duration,
                    scope=scope,
                    ignore_stale=ignore_stale,
                )
            else:
                # Compatibility fallback for lightweight test/controller
                # stand-ins: sequential resolution (no cross-group sharing).
                results = []
                for group_tokens in groups_in:
                    res = self.resolve_pending(
                        group_tokens,
                        action,
                        duration,
                        scope=scope,
                        ignore_stale=ignore_stale,
                        learn=learn,
                    )
                    if not res.ok:
                        break
                    results.append(res)
                else:
                    res = OperationResult(
                        True, rule=results[0].rule if results else None
                    )
                    res.resolved_tokens = sum(
                        int(getattr(item, "resolved_tokens", 0))
                        for item in results
                    )
                    res.resolved_groups = len(results)
                    res.rules = [
                        item.rule for item in results if item.rule is not None
                    ]
                    return res
        except Exception as exc:
            LOG.exception("resolve_pending_groups failed")
            return OperationResult(False, str(exc))
        if res.ok:
            try:
                self._refresh_pending()
            except Exception:
                LOG.exception("error refreshing pending decisions")
            if learn_entries:
                try:
                    self._record_learned(learn_entries)
                except Exception:
                    LOG.exception("could not record learned allow")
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
                        result = OperationResult(True, rule=clone(active[0]))
                        # No change was made: preserve the existing state so
                        # an Undo action can never delete an already-active
                        # block, and let the UI suppress Undo for a no-op.
                        result.previous_rule = clone(active[0])
                        result.changed = False
                        return result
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
            if not is_app_wide_rule(rule):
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

    @staticmethod
    def _app_match_fields(app_identifier: str) -> dict:
        ident = (app_identifier or "").strip()
        return {
            "process_path": ident,
            "process_command": ident,
            "process_id": None,
            "user_id": None,
        }

    def _effective_app_rule(self, app_identifier: str, rules=None):
        """Return (rule, action) with the daemon's FindFirstMatch semantics."""
        app_rules = self._app_only_rules(app_identifier, rules)
        return permission_for_connection(
            app_rules, self._app_match_fields(app_identifier)
        )

    def app_permission_state(self, app_identifier: str) -> str:
        _rule, action = self._effective_app_rule(app_identifier)
        if action == ACTION_ALLOW:
            return "allowed"
        if action:
            return "blocked"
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
                previous_rules = [clone(r) for r in app_rules]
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
                    result = OperationResult(
                        True,
                        rule=app_rules[0] if app_rules else None,
                        previous_rule=None,
                    )
                    result.previous_rules = previous_rules
                    return result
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
                    if not res.ok:
                        return res
                    # Deny/reject short-circuits FindFirstMatch, and multiple
                    # app-only rules disagreeing with the master control must
                    # not silently keep the app in the opposite state.
                    for other in app_rules:
                        if other.name == target.name:
                            continue
                        if not other.enabled:
                            continue
                        other_action = str(getattr(other, "action", "") or "")
                        if (action == ACTION_ALLOW and other_action != ACTION_ALLOW) or (
                            action != ACTION_ALLOW and other_action == ACTION_ALLOW
                        ):
                            toggle = self.service.toggle_rule(other, False)
                            if not toggle.ok:
                                # Roll back target edit and any already-disabled
                                # rules so a partial failure is never left.
                                self.service.restore_rule(previous)
                                for done in previous_rules:
                                    if done.name != target.name and done.enabled:
                                        self.service.restore_rule(done)
                                return toggle
                    res.previous_rule = previous
                    result = res
                    result.previous_rules = previous_rules
                    return result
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
                    try:
                        res.previous_rules = previous_rules
                    except Exception:
                        pass
                return res

        self._run_async(fn, callback)
