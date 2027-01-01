"""Qt-facing controller bridging the gRPC core and the netwatch sampler."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
from concurrent import futures
from dataclasses import dataclass, replace
from types import SimpleNamespace
from typing import Callable, Iterable

from PyQt5.QtCore import QObject, QSettings, QTimer, pyqtSignal

from .. import agent_signal
from .. import autopolicy
from ..appident import any_version_pattern, newest_version_path
from ..blocklog import BlockLog
from .. import netcommon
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
_HELPER_SEARCH_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")


def _strict_bool_setting(value: object, default: bool = False) -> bool:
    """Parse persisted booleans strictly.

    QSettings/QVariant's ``type=bool`` coercion treats arbitrary non-empty
    strings such as ``"off"`` or ``"maybe"`` as True.  Only real booleans,
    0/1 (or their string forms) and exact case-insensitive ``true``/``false``
    are accepted; everything else falls back to *default*.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value == 0:
            return False
        if value == 1:
            return True
        return bool(default)
    if isinstance(value, float):
        if value == 0.0:
            return False
        if value == 1.0:
            return True
        return bool(default)
    if isinstance(value, str):
        if value.casefold() == "true" or value == "1":
            return True
        if value.casefold() == "false" or value == "0":
            return False
        return bool(default)
    return bool(default)


def _trusted_helper_path(name: str) -> str:
    """Resolve a Gatekeeper helper binary to a trusted absolute path.

    Never consults inherited PATH: only fixed system directories are checked
    and the candidate must pass the trusted system executable validation.
    """
    try:
        helper_name = str(name or "").strip()
        if (
            not helper_name
            or helper_name != os.path.basename(helper_name)
            or helper_name in (".", "..")
        ):
            return ""
        nc_helper = getattr(netcommon, "trusted_helper_path", None)
        if callable(nc_helper):
            try:
                candidate = nc_helper(helper_name)
                candidate = str(candidate or "").strip()
                if (
                    candidate
                    and os.path.isabs(candidate)
                    and autopolicy.is_trusted_system_executable(candidate)
                ):
                    return os.path.normpath(candidate)
            except Exception:
                return ""
            return ""
        for directory in _HELPER_SEARCH_DIRS:
            candidate = os.path.join(directory, helper_name)
            if autopolicy.is_trusted_system_executable(candidate):
                return os.path.normpath(candidate)
        return ""
    except Exception:
        return ""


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

    @property
    def deadline(self) -> float | None:
        """Earliest time opensnitchd stops waiting for any grouped request."""
        known = [
            value
            for value in (getattr(e, "deadline", None) for e in self.entries)
            if value is not None
        ]
        return min(known) if known else None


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
    block_history_changed = pyqtSignal()

    def __init__(
        self,
        service: GatekeeperService,
        bridge: CoreBridge,
        socket_uri: str,
        settings: QSettings | None = None,
        whois_enabled: bool = True,
        sample_interval: float = 1.0,
        agent_signal_enabled: bool = False,
        agent_status_path: str | os.PathLike | None = None,
    ):
        super().__init__()
        self.service = service
        self._bridge = bridge
        self.socket_uri = socket_uri
        self.settings = settings or QSettings("Gatekeeper", "Gatekeeper")
        # Agent status signalling is opt-in so tests/library controllers never
        # touch the live user status file by default.
        self._agent_signal_enabled = bool(agent_signal_enabled)
        self._agent_status_path = agent_status_path
        self._agent_meta_by_token: dict[int, dict] = {}
        self._agent_live_tokens: set[int] = set()
        self._agent_awaiting_confirm: set[int] = set()
        self._agent_removed_tokens: set[int] = set()
        self._agent_confirmed_tokens: set[int] = set()
        self._agent_recent_decisions: list[dict] = []
        self._agent_started = False
        self._agent_status_owned = False
        self._agent_status_token = (
            secrets.token_hex(16) if self._agent_signal_enabled else ""
        )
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
        self._block_log = BlockLog()
        self._mask = _strict_bool_setting(
            self.settings.value("privacy/mask", False), False
        )
        self._shutting_down = False
        self._pending_refresh_scheduled = False
        self._lookup_helpers_inflight = False
        self._lookup_helpers_retry = False
        self._lookup_helpers_failed = False
        self._auto_config = self._load_auto_config()
        self._auto_learned: list[autopolicy.LearnedAllow] = self._load_auto_learned()
        self._auto_decisions: list[autopolicy.AutoRecord] = []
        self._auto_tokens: set[int] = set()
        self._pending_auto_records: dict[int, autopolicy.AutoRecord] = {}
        self._pending_auto_peers: dict[int, str] = {}
        self._auto_confirmed: dict[int, dict] = {}
        self._dropped_tokens: set[int] = set()
        self._pending_learn: dict[int, autopolicy.LearnedAllow] = {}
        self._provisional_learn: dict[int, autopolicy.LearnedAllow] = {}
        self._early_learn_confirm: dict[int, dict] = {}

        self._snapshot_bridge = _SnapshotBridge()
        self._snapshot_bridge.snapshot.connect(self._on_snapshot)
        self.worker = NetwatchWorker(
            on_snapshot=self._snapshot_bridge.snapshot.emit,
            interval=sample_interval,
            whois_enabled=whois_enabled,
        )
        self.worker.set_lookups_enabled(not self._mask)
        self._bridge.event.connect(self.on_core_event)
        # Agent status initialization/writing is deferred until start(), once
        # the server lock is held.  A second launch that fails with
        # AlreadyRunningError must never create or clear the running
        # instance's status file.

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

    @property
    def unanswered_outcome(self) -> str:
        """What opensnitchd does when nobody answers: blocked/allowed/""."""
        try:
            action = self.service.default_action()
        except Exception:
            return ""
        return {"allow": "allowed", "deny": "blocked", "reject": "blocked"}.get(
            action, ""
        )

    def service_configured(self) -> bool:
        return bool(self._status.get("subscribed"))

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        self.worker.start()
        self.emit_all_state()
        self._ensure_lookup_helpers_async()
        self._apply_auto_policy()
        if self._agent_signal_enabled:
            self._agent_started = True
            try:
                self._agent_record_pending_infos(self._pending)
            except Exception:
                LOG.debug(
                    "could not initialize agent pending metadata",
                    exc_info=True,
                )
            self._agent_sync_and_write()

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
        self._agent_clear_status()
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
        old_conn = (self.connected, self.protected)
        self._status = self.service.primary_status()
        self.status_changed.emit(self._status)
        if self._agent_signal_enabled and (
            (self.connected, self.protected) != old_conn
        ):
            self._agent_write_status()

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
        if self._agent_signal_enabled:
            try:
                self._agent_on_pending_refresh(pending, missed)
            except Exception:
                LOG.debug(
                    "could not update agent status after pending refresh",
                    exc_info=True,
                )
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
                if self._agent_signal_enabled:
                    try:
                        self._agent_on_pending_added(payload)
                    except Exception:
                        LOG.debug(
                            "could not track pending agent metadata",
                            exc_info=True,
                        )
                self._apply_auto_policy()
                if self._agent_signal_enabled:
                    self._agent_sync_and_write()
                self._schedule_pending_refresh()
            elif name == "pending_removed":
                self._handle_pending_removed(payload)
                if self._agent_signal_enabled:
                    self._agent_sync_and_write()
                self._schedule_pending_refresh()
            elif name == "missed_changed":
                self._reap_missed_tokens()
                if self._agent_signal_enabled:
                    self._agent_sync_and_write()
                self._schedule_pending_refresh()
                self._record_blocked_timeouts()
            elif name == "pending_confirmed":
                if isinstance(payload, dict):
                    self._handle_pending_confirmed(payload)
            elif name == "ping":
                if isinstance(payload, dict):
                    version = str(payload.get("daemon_version", "") or "").strip()
                    if version and version != self._daemon_version:
                        self._daemon_version = version
                        self._refresh_status()
                    self._record_blocked_stats(payload)
            elif name == "alert":
                if isinstance(payload, dict):
                    alert = payload.get("alert")
                    atype = int(getattr(alert, "type", 2))
                    kind = "warning" if atype in (0, 1) else "info"
                    self.alert_received.emit(payload, kind)
        except Exception:
            LOG.exception("error handling core event %s", name)

    # -- block history -----------------------------------------------------

    def block_history(self) -> list:
        return self._block_log.entries()

    def clear_block_history(self) -> None:
        self._block_log.clear()
        self.block_history_changed.emit()

    def _default_blocks(self) -> bool:
        return self.unanswered_outcome == "blocked"

    def _record_blocked_stats(self, payload: dict) -> None:
        stats = payload.get("stats")
        if stats is None:
            return
        peer = str(payload.get("peer", "") or "")
        if self._block_log.add_stats(peer, stats, self._default_blocks()):
            self.block_history_changed.emit()

    def _record_blocked_timeouts(self) -> None:
        if self._block_log.add_missed(
            self.service.get_missed(), self._default_blocks()
        ):
            self.block_history_changed.emit()

    @staticmethod
    def _rule_is_allow_once(rule) -> bool:
        if rule is None:
            return False
        try:
            action = str(getattr(rule, "action", "") or "")
            duration = str(getattr(rule, "duration", "") or "")
        except Exception:
            return False
        return action == ACTION_ALLOW and duration == DURATION_ONCE

    def _trim_dropped_tokens(self) -> None:
        while len(self._dropped_tokens) > _AUTO_TOKEN_SUPPRESS_LIMIT:
            self._dropped_tokens.pop()

    def _commit_auto_record(self, record: autopolicy.AutoRecord) -> None:
        self._auto_decisions.append(record)
        if len(self._auto_decisions) > _AUTO_LOG_LIMIT:
            self._auto_decisions = self._auto_decisions[-_AUTO_LOG_LIMIT:]
        conn = record.connection
        if self._mask:
            logged_app = "Hidden app"
            logged_destination = "Hidden destination"
        else:
            logged_app = (
                str(getattr(conn, "process_path", "") or "").strip()
                or "unknown app"
            )
            logged_destination = str(
                getattr(conn, "dst_host", "")
                or getattr(conn, "dst_ip", "")
                or "destination"
            )
        LOG.info(
            "auto-allowed %s -> %s (%s)",
            logged_app,
            logged_destination,
            record.code,
        )
        self._emit_auto_state()

    def _finalize_auto_token(self, token: int) -> bool:
        record = self._pending_auto_records.pop(token, None)
        confirmed = self._auto_confirmed.pop(token, None)
        expected_peer = self._pending_auto_peers.pop(token, "")
        self._auto_tokens.discard(token)
        # Keep duplicate/late confirmation events from falling through to the
        # manual "Allowed once" toast path.
        self._dropped_tokens.add(token)
        self._trim_dropped_tokens()
        if record is None or not isinstance(confirmed, dict):
            return False
        peer = str(confirmed.get("peer", "") or "").strip()
        if expected_peer and peer and peer != expected_peer:
            return False
        if not self._rule_is_allow_once(confirmed.get("rule")):
            return False
        self._commit_auto_record(record)
        return True

    def _handle_pending_confirmed(self, payload: dict) -> None:
        try:
            token = int(payload.get("token", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            token = 0
        rule = payload.get("rule")
        if token and token in self._dropped_tokens:
            self._dropped_tokens.discard(token)
            self._pending_learn.pop(token, None)
            return
        if token and rule is not None and self._agent_signal_enabled:
            try:
                self._agent_record_confirmation(token, rule)
            except Exception:
                LOG.debug(
                    "could not record agent decision confirmation",
                    exc_info=True,
                )
        if token and (
            token in self._auto_tokens
            or token in self._pending_auto_records
            or token in self._auto_confirmed
        ):
            # Auto-allowed requests are logged in the auto audit only after
            # the matching Allow+Once confirmation arrives; they never emit
            # the manual "Allowed once" toast.
            if token in self._auto_confirmed:
                return
            self._auto_confirmed[token] = {
                "rule": rule,
                "peer": payload.get("peer"),
            }
            if token in self._pending_auto_records:
                try:
                    self._finalize_auto_token(token)
                except Exception:
                    LOG.exception("could not finalize automatic decision record")
            return
        entry = self._pending_learn.pop(token, None) if token else None
        provisional = (
            self._provisional_learn.get(token) if token else None
        )
        if rule is None:
            if token:
                self._early_learn_confirm.pop(token, None)
            return
        if entry is not None and self._rule_is_allow_once(rule):
            confirmed_peer = str(payload.get("peer", "") or "").strip()
            if (
                entry.peer
                and confirmed_peer
                and confirmed_peer != entry.peer
            ):
                pass
            else:
                try:
                    self._record_learned([entry])
                except Exception:
                    LOG.exception("could not record learned allow")
        elif provisional is not None:
            # Confirmation arrived before resolve_pending returned/queued the
            # learned candidate.  Buffer it and validate once the result says
            # which tokens actually resolved.
            self._early_learn_confirm[token] = {
                "rule": rule,
                "peer": payload.get("peer"),
            }
            while len(self._early_learn_confirm) > _AUTO_TOKEN_SUPPRESS_LIMIT:
                self._early_learn_confirm.pop(
                    next(iter(self._early_learn_confirm))
                )
        self.pending_confirmed.emit(clone(rule))

    def _clear_token_tracking(self, token) -> None:
        try:
            value = int(token or 0)
        except (TypeError, ValueError, OverflowError):
            return
        if not value:
            return
        self._auto_tokens.discard(value)
        self._pending_auto_records.pop(value, None)
        self._pending_auto_peers.pop(value, None)
        self._auto_confirmed.pop(value, None)
        self._pending_learn.pop(value, None)
        self._provisional_learn.pop(value, None)
        self._early_learn_confirm.pop(value, None)
        # Tokens disappear on cancel/missed/failed; ignore any late forged
        # confirmation event for them.  (Auto tokens in particular must not
        # produce an audit record or manual toast after cancellation.)
        self._dropped_tokens.add(value)
        self._trim_dropped_tokens()

    def _discard_auto_tracking(self, tokens: Iterable[int]) -> None:
        for token in tokens:
            try:
                value = int(token)
            except (TypeError, ValueError, OverflowError):
                continue
            if not value:
                continue
            self._auto_tokens.discard(value)
            self._pending_auto_records.pop(value, None)
            self._pending_auto_peers.pop(value, None)
            self._auto_confirmed.pop(value, None)

    def _handle_pending_removed(self, payload: object) -> None:
        if not isinstance(payload, dict):
            return
        token = payload.get("token")
        entry = payload.get("entry")
        if not token:
            token = getattr(entry, "token", None)
        reason = str(payload.get("reason", "") or "")
        missed = bool(payload.get("missed", False))
        if self._agent_signal_enabled:
            try:
                self._agent_on_pending_removed(
                    token, reason, missed, entry
                )
            except Exception:
                LOG.debug(
                    "could not record agent pending removal", exc_info=True
                )
        if reason != "decided" or missed:
            self._clear_token_tracking(token)

    def _reap_missed_tokens(self) -> None:
        try:
            missed = self.service.get_missed()
        except Exception:
            return
        for item in missed or ():
            token = getattr(item, "token", None)
            if token:
                self._clear_token_tracking(token)
                if self._agent_signal_enabled:
                    try:
                        self._agent_on_missed_item(item)
                    except Exception:
                        LOG.debug(
                            "could not record missed agent decision",
                            exc_info=True,
                        )

    # -- agent status signal ------------------------------------------------

    @staticmethod
    def _agent_token(value: object) -> int:
        if isinstance(value, bool):
            return 0
        try:
            token = int(value or 0)
        except (TypeError, ValueError, OverflowError):
            return 0
        return token if token > 0 else 0

    @classmethod
    def _agent_meta_from_connection(
        cls, token: object, connection: object, since: object = None
    ) -> dict | None:
        token_value = cls._agent_token(token)
        if not token_value or connection is None:
            return None
        process_path = str(
            getattr(connection, "process_path", "") or ""
        ).strip()
        if process_path:
            app = os.path.basename(process_path.rstrip("/")) or "Unknown app"
        else:
            app = "Unknown app"
        host = str(getattr(connection, "dst_host", "") or "").strip()
        ip = str(getattr(connection, "dst_ip", "") or "").strip()
        port = _to_port(getattr(connection, "dst_port", 0))
        if port < 0:
            port = 0
        protocol = str(getattr(connection, "protocol", "") or "").strip()
        meta = {
            "token": token_value,
            "app": app,
            "host": host,
            "ip": ip,
            "port": port,
            "protocol": protocol,
        }
        if since is not None:
            try:
                meta["since"] = float(since)
            except (TypeError, ValueError, OverflowError):
                pass
        return meta

    @classmethod
    def _agent_meta_from_item(
        cls, item: object, token: object = None
    ) -> dict | None:
        if item is None:
            return None
        if isinstance(item, dict):
            if "entry" in item and "connection" not in item:
                return cls._agent_meta_from_item(item.get("entry"), token)
            if "connection" in item:
                tok = token if token is not None else item.get("token")
                since = item.get("created", item.get("since"))
                return cls._agent_meta_from_connection(
                    tok, item.get("connection"), since
                )
            tok = cls._agent_token(
                token if token is not None else item.get("token")
            )
            if not tok:
                return None
            app = str(item.get("app") or "").strip()
            if app:
                if "/" in app:
                    app = os.path.basename(app.rstrip("/")) or "Unknown app"
            else:
                app = "Unknown app"
            host = str(item.get("host") or item.get("dst_host") or "").strip()
            ip = str(item.get("ip") or item.get("dst_ip") or "").strip()
            port = _to_port(item.get("port", item.get("dst_port", 0)))
            if port < 0:
                port = 0
            protocol = str(item.get("protocol") or "").strip()
            meta = {
                "token": tok,
                "app": app,
                "host": host,
                "ip": ip,
                "port": port,
                "protocol": protocol,
            }
            since = item.get("since", item.get("created"))
            if since is not None:
                try:
                    meta["since"] = float(since)
                except (TypeError, ValueError, OverflowError):
                    pass
            return meta
        conn = getattr(item, "connection", None)
        tok = token if token is not None else getattr(item, "token", None)
        since = getattr(item, "created", None)
        if since is None:
            since = getattr(item, "missed_at", None)
        if conn is not None:
            return cls._agent_meta_from_connection(tok, conn, since)
        token_value = cls._agent_token(tok)
        if not token_value:
            return None
        app = str(getattr(item, "app", "") or "").strip()
        if app:
            if "/" in app:
                app = os.path.basename(app.rstrip("/")) or "Unknown app"
        else:
            app = "Unknown app"
        host = str(
            getattr(item, "host", "") or getattr(item, "dst_host", "") or ""
        ).strip()
        ip = str(
            getattr(item, "ip", "") or getattr(item, "dst_ip", "") or ""
        ).strip()
        port = _to_port(
            getattr(item, "port", getattr(item, "dst_port", 0))
        )
        if port < 0:
            port = 0
        protocol = str(getattr(item, "protocol", "") or "").strip()
        meta = {
            "token": token_value,
            "app": app,
            "host": host,
            "ip": ip,
            "port": port,
            "protocol": protocol,
        }
        if since is not None:
            try:
                meta["since"] = float(since)
            except (TypeError, ValueError, OverflowError):
                pass
        return meta

    def _agent_store_meta(self, meta: dict | None) -> None:
        if not meta:
            return
        token = meta.get("token")
        if not token:
            return
        self._agent_meta_by_token[token] = meta
        while len(self._agent_meta_by_token) > 256:
            oldest = next(iter(self._agent_meta_by_token))
            self._agent_meta_by_token.pop(oldest, None)

    def _agent_filter_pending(self, pending) -> list:
        result = []
        for info in pending or ():
            if isinstance(info, dict):
                token = self._agent_token(info.get("token"))
            else:
                token = self._agent_token(getattr(info, "token", None))
            if token and token in self._agent_removed_tokens:
                continue
            result.append(info)
        return result

    def _agent_current_pending(self) -> list:
        try:
            snapshot = self.service.pending_snapshot()
        except Exception:
            snapshot = None
        if not isinstance(snapshot, (list, tuple)):
            snapshot = self._pending
        return self._agent_filter_pending(list(snapshot))

    def _agent_record_pending_infos(self, pending) -> None:
        for item in pending or ():
            meta = self._agent_meta_from_item(item)
            if not meta:
                continue
            token = meta["token"]
            self._agent_store_meta(meta)
            self._agent_live_tokens.add(token)
            self._agent_removed_tokens.discard(token)
            self._agent_awaiting_confirm.discard(token)
            self._agent_confirmed_tokens.discard(token)

    def _agent_record_decision(
        self,
        token: object,
        action: str,
        duration: object,
        at: object,
        meta: dict | None,
    ) -> None:
        if not self._agent_signal_enabled:
            return
        token_value = self._agent_token(token)
        if not token_value:
            return
        action_text = str(action or "").strip().lower()
        if action_text not in (
            "allow",
            "deny",
            "reject",
            "cancelled",
            "missed",
        ):
            action_text = "missed"
        meta = meta or self._agent_meta_by_token.get(token_value) or {}
        try:
            at_value = float(at)
        except (TypeError, ValueError, OverflowError):
            at_value = time.time()
        record = {
            "token": token_value,
            "at": at_value,
            "action": action_text,
            "duration": str(duration or ""),
            "app": str(meta.get("app") or "Unknown app"),
            "host": str(meta.get("host") or ""),
            "ip": str(meta.get("ip") or ""),
            "port": max(0, _to_port(meta.get("port", 0))),
            "protocol": str(meta.get("protocol") or ""),
        }
        existing_index = None
        for index, existing in enumerate(self._agent_recent_decisions):
            if existing.get("token") == token_value:
                existing_index = index
        if existing_index is not None:
            existing = self._agent_recent_decisions[existing_index]
            existing_action = str(existing.get("action") or "")
            if action_text in ("allow", "deny", "reject"):
                self._agent_recent_decisions.pop(existing_index)
                self._agent_recent_decisions.append(record)
            elif existing_action in ("allow", "deny", "reject"):
                return
            else:
                self._agent_recent_decisions.pop(existing_index)
                self._agent_recent_decisions.append(record)
        else:
            self._agent_recent_decisions.append(record)
        limit = agent_signal.MAX_RECENT_DECISIONS
        if len(self._agent_recent_decisions) > limit:
            self._agent_recent_decisions = self._agent_recent_decisions[-limit:]

    def _agent_record_confirmation(self, token: object, rule: object) -> None:
        if not self._agent_signal_enabled:
            return
        token_value = self._agent_token(token)
        if not token_value or rule is None:
            return
        if isinstance(rule, dict):
            action_value = rule.get("action")
            duration_value = rule.get("duration")
        else:
            action_value = getattr(rule, "action", "")
            duration_value = getattr(rule, "duration", "")
        action_raw = str(action_value or "").strip().lower()
        action = {
            "allowed": "allow",
            "block": "deny",
            "blocked": "deny",
            "denied": "deny",
            "rejected": "reject",
        }.get(action_raw, action_raw)
        if action not in ("allow", "deny", "reject"):
            return
        duration = str(duration_value or "")
        self._agent_record_decision(
            token_value,
            action,
            duration,
            time.time(),
            self._agent_meta_by_token.get(token_value),
        )
        self._agent_live_tokens.discard(token_value)
        self._agent_awaiting_confirm.discard(token_value)
        self._agent_removed_tokens.add(token_value)
        self._agent_confirmed_tokens.add(token_value)
        while len(self._agent_confirmed_tokens) > 1024:
            self._agent_confirmed_tokens.pop()
        self._agent_write_status()

    def _agent_on_pending_added(self, payload: object) -> None:
        if not self._agent_signal_enabled:
            return
        meta = self._agent_meta_from_item(payload)
        if not meta:
            return
        token = meta["token"]
        self._agent_store_meta(meta)
        self._agent_live_tokens.add(token)
        self._agent_removed_tokens.discard(token)
        self._agent_awaiting_confirm.discard(token)
        self._agent_confirmed_tokens.discard(token)

    def _agent_on_pending_removed(
        self,
        token: object,
        reason: str,
        missed: bool,
        entry: object,
    ) -> None:
        if not self._agent_signal_enabled:
            return
        token_value = self._agent_token(token)
        if not token_value:
            return
        meta = self._agent_meta_from_item(entry, token=token_value)
        if meta:
            self._agent_store_meta(meta)
        meta = self._agent_meta_by_token.get(token_value) or meta
        if reason == "decided" and not missed:
            self._agent_live_tokens.discard(token_value)
            if token_value not in self._agent_confirmed_tokens:
                self._agent_awaiting_confirm.add(token_value)
            self._agent_removed_tokens.add(token_value)
            return
        if reason in ("cancelled", "shutdown"):
            action = "cancelled"
        else:
            action = "missed"
        self._agent_record_decision(
            token_value, action, "", time.time(), meta
        )
        self._agent_live_tokens.discard(token_value)
        self._agent_awaiting_confirm.discard(token_value)
        self._agent_removed_tokens.add(token_value)

    def _agent_on_missed_item(self, item: object) -> None:
        if not self._agent_signal_enabled or item is None:
            return
        if isinstance(item, dict):
            token = self._agent_token(item.get("token"))
            reason = str(item.get("reason", "") or "")
            at_raw = item.get("missed_at", item.get("at"))
        else:
            token = self._agent_token(getattr(item, "token", None))
            reason = str(getattr(item, "reason", "") or "")
            at_raw = getattr(item, "missed_at", None)
        if not token:
            return
        if (
            token not in self._agent_live_tokens
            and token not in self._agent_awaiting_confirm
        ):
            return
        meta = self._agent_meta_from_item(item, token=token)
        if meta:
            self._agent_store_meta(meta)
        meta = meta or self._agent_meta_by_token.get(token)
        action = (
            "cancelled"
            if reason.strip().lower() == "cancelled"
            else "missed"
        )
        at = at_raw if at_raw is not None else time.time()
        self._agent_record_decision(token, action, "", at, meta)
        self._agent_live_tokens.discard(token)
        self._agent_awaiting_confirm.discard(token)
        self._agent_removed_tokens.add(token)

    def _agent_mark_awaiting(self, tokens: Iterable[object]) -> None:
        if not self._agent_signal_enabled:
            return
        for raw_token in tokens or ():
            token = self._agent_token(raw_token)
            if not token:
                continue
            self._agent_live_tokens.discard(token)
            self._agent_removed_tokens.add(token)
            if token in self._agent_confirmed_tokens:
                continue
            self._agent_awaiting_confirm.add(token)

    def _agent_mark_resolved_result(
        self,
        res: object,
        requested_tokens: Iterable[object],
        *,
        ignore_stale: bool = False,
    ) -> None:
        if not self._agent_signal_enabled:
            return
        try:
            raw_ids = getattr(res, "resolved_token_ids", None)
        except Exception:
            raw_ids = None
        resolved = self._resolved_token_ids(
            res,
            requested_tokens,
            allow_missing_count=False,
            ignore_stale=ignore_stale,
        )
        if (
            not resolved
            and raw_ids is None
            and self._result_resolved_count(res) is None
        ):
            # Legacy result without resolved_token_ids/resolved_tokens: use
            # the pending snapshot diff so only tokens that actually left the
            # queue are marked awaiting confirmation.
            pending_after = self._pending_token_set()
            if pending_after is not None:
                requested: list[int] = []
                seen: set[int] = set()
                for raw_token in requested_tokens or ():
                    token = self._agent_token(raw_token)
                    if token and token not in seen:
                        seen.add(token)
                        requested.append(token)
                resolved = [
                    token for token in requested if token not in pending_after
                ]
        if resolved:
            self._agent_mark_awaiting(resolved)

    def _agent_reconcile(self, pending, missed=None) -> None:
        now = time.time()
        pending_tokens: set[int] = set()
        for info in pending or ():
            meta = self._agent_meta_from_item(info)
            if not meta:
                continue
            token = meta["token"]
            pending_tokens.add(token)
            self._agent_store_meta(meta)
            if token not in self._agent_live_tokens:
                self._agent_awaiting_confirm.discard(token)
                self._agent_removed_tokens.discard(token)
                self._agent_confirmed_tokens.discard(token)
            self._agent_live_tokens.add(token)

        missed_by_token: dict[int, object] = {}
        for item in missed or ():
            if isinstance(item, dict):
                token = self._agent_token(item.get("token"))
            else:
                token = self._agent_token(getattr(item, "token", None))
            if token:
                missed_by_token[token] = item

        for token in list(self._agent_live_tokens):
            if token in pending_tokens:
                continue
            if token in self._agent_awaiting_confirm:
                self._agent_live_tokens.discard(token)
                item = missed_by_token.get(token)
                if item is not None:
                    self._agent_on_missed_item(item)
                continue
            item = missed_by_token.get(token)
            if item is not None:
                self._agent_on_missed_item(item)
                continue
            self._agent_live_tokens.discard(token)
            self._agent_record_decision(
                token,
                "missed",
                "",
                now,
                self._agent_meta_by_token.get(token),
            )
            self._agent_removed_tokens.add(token)

        for token in list(self._agent_awaiting_confirm):
            item = missed_by_token.get(token)
            if item is not None:
                self._agent_on_missed_item(item)

    def _agent_on_pending_refresh(self, pending, missed) -> None:
        if not self._agent_signal_enabled:
            return
        filtered = self._agent_filter_pending(pending)
        self._agent_reconcile(filtered, missed)
        self._agent_write_status(pending=filtered)

    def _agent_sync_and_write(self) -> None:
        if not self._agent_signal_enabled or self._shutting_down:
            return
        try:
            pending = self._agent_current_pending()
            try:
                missed = self.service.get_missed()
            except Exception:
                missed = None
            self._agent_reconcile(pending, missed)
            self._agent_write_status(pending=pending)
        except Exception:
            LOG.debug("could not sync agent status file", exc_info=True)

    def _agent_effective_pending(self, pending) -> list:
        items: list = []
        seen_tokens: set[int] = set()
        for item in pending or ():
            if isinstance(item, dict):
                token = self._agent_token(item.get("token"))
            else:
                token = self._agent_token(getattr(item, "token", None))
            if token:
                seen_tokens.add(token)
            items.append(item)
        # Tokens resolved by the UI stay visible as pending until the matching
        # pending_confirmed arrives, so --agent-wait never resolves in the gap
        # between pending_removed and confirmation.
        for token in sorted(self._agent_awaiting_confirm):
            if token in seen_tokens:
                continue
            meta = self._agent_meta_by_token.get(token) or {"token": token}
            items.append(dict(meta))
            seen_tokens.add(token)
        return items

    def _agent_write_status(self, pending=None) -> None:
        if (
            not self._agent_signal_enabled
            or self._shutting_down
            or not self._agent_started
        ):
            return
        try:
            if pending is None:
                pending = self._agent_current_pending()
            pending = self._agent_effective_pending(pending)
            status = agent_signal.build_status(
                pending=pending,
                recent_decisions=self._agent_recent_decisions,
                mask=self._mask,
                connected=self.connected,
                protected=self.protected,
                pid=os.getpid(),
                instance=self._agent_status_token,
            )
            agent_signal.write_status(status, self._agent_status_path)
            self._agent_status_owned = True
        except Exception:
            LOG.debug("could not write agent status file", exc_info=True)

    def _agent_clear_status(self) -> None:
        if not self._agent_signal_enabled or not self._agent_status_owned:
            return
        try:
            status = agent_signal.read_status(self._agent_status_path)
            if status is None:
                return
            gatekeeper = status.get("gatekeeper")
            if (
                not isinstance(gatekeeper, dict)
                or gatekeeper.get("instance") != self._agent_status_token
            ):
                # Another Gatekeeper instance replaced the status file; never
                # remove a file this controller no longer owns.
                self._agent_status_owned = False
                return
            agent_signal.clear_status(self._agent_status_path)
            self._agent_status_owned = False
        except Exception:
            LOG.debug("could not clear agent status file", exc_info=True)

    # -- Gatekeeper lookup helper allow rules ------------------------------

    def _lookup_helper_paths(self) -> list[tuple[str, str]]:
        """Executables Gatekeeper itself spawns for WHOIS/PTR enrichment."""
        if not getattr(getattr(self.worker, "resolver", None), "enabled", True):
            return []
        helpers: list[tuple[str, str]] = []
        whois = _trusted_helper_path("whois")
        if whois:
            helpers.append(
                (whois, "Gatekeeper can look up domain owners with WHOIS — Always")
            )
        getent = _trusted_helper_path("getent")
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
                raw = self.settings.value(key, default)
            except Exception:
                return bool(default)
            return _strict_bool_setting(raw, bool(default))

        return autopolicy.AutoConfig(
            enabled=flag("auto/enabled", False),
            allow_loopback=flag("auto/loopback", False),
            allow_standard_processes=flag("auto/standard_processes", False),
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
        entries.sort(
            key=lambda e: (e.added_at, e.peer, e.app_key, e.destination)
        )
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

    def _learned_key_set(self, peer: str | None = None) -> set:
        if peer is None:
            return {
                entry.key for entry in self._auto_learned if entry.peer
            }
        peer_text = str(peer or "").strip()
        if not peer_text:
            return set()
        return {
            entry.key
            for entry in self._auto_learned
            if entry.peer == peer_text
        }

    def _peer_subscribed(self, peer: str) -> bool:
        """Best-effort subscription/online guard when the service exposes it.

        Services without node_snapshots (lightweight stand-ins) rely on
        get_rules(peer=...) failing closed instead.
        """
        snapshots_fn = getattr(self.service, "node_snapshots", None)
        if not callable(snapshots_fn):
            return True
        try:
            snapshots = snapshots_fn()
        except Exception:
            LOG.exception("could not read node snapshots for peer %s", peer)
            return False
        if not isinstance(snapshots, (list, tuple)):
            return False
        for snapshot in snapshots:
            if not isinstance(snapshot, dict):
                continue
            if str(snapshot.get("peer", "") or "") != peer:
                continue
            if not bool(snapshot.get("subscribed", False)):
                return False
            if "online" in snapshot and not bool(snapshot.get("online", False)):
                return False
            return True
        return False

    def _rules_for_peer(self, peer) -> list | None:
        """Read rules for *peer*; return None when they are unavailable.

        Never falls back to another peer's rules or an empty list, because
        that would let auto-allow override a Block permission we failed to
        read.
        """
        text = str(peer or "").strip()
        if not text:
            return None
        if not self._peer_subscribed(text):
            return None
        try:
            rules = self.service.get_rules(peer=text)
        except TypeError:
            # Minimal stand-ins without per-peer support cannot prove this
            # peer's rules; fail closed instead of trusting the primary peer.
            LOG.warning("service cannot read rules per peer; skipping auto policy")
            return None
        except Exception:
            LOG.exception("could not read rules for peer %s", text)
            return None
        if not isinstance(rules, list):
            return None
        return list(rules)

    @staticmethod
    def _peer_is_local_unix(peer) -> bool:
        return str(peer or "").strip().startswith("unix")

    def _pending_token_set(self) -> set[int] | None:
        try:
            snapshot = self.service.pending_snapshot()
        except Exception:
            return None
        tokens: set[int] = set()
        for info in snapshot or ():
            try:
                token = int(getattr(info, "token", 0) or 0)
            except (TypeError, ValueError, OverflowError):
                continue
            if token:
                tokens.add(token)
        return tokens

    @staticmethod
    def _result_resolved_count(res) -> int | None:
        raw = getattr(res, "resolved_tokens", None)
        if raw is None:
            return None
        try:
            count = int(raw)
        except (TypeError, ValueError, OverflowError):
            return None
        if count < 0:
            return None
        return count

    def _resolved_token_ids(
        self,
        res,
        requested_tokens,
        *,
        allow_missing_count: bool,
        ignore_stale: bool,
    ) -> list[int] | None:
        """Return exact resolved token IDs, or None when the result is unusable.

        Prefers the daemon's authoritative ``resolved_token_ids`` list.  For
        older stand-ins that only expose ``resolved_tokens`` this falls back
        to the previous count/pending-diff logic (and fails closed on an
        ambiguous subset).
        """
        requested: list[int] = []
        seen: set[int] = set()
        for token in requested_tokens:
            if isinstance(token, bool):
                continue
            try:
                value = int(token)
            except (TypeError, ValueError, OverflowError):
                continue
            if value and value not in seen:
                seen.add(value)
                requested.append(value)
        if not requested:
            return None
        try:
            raw_ids = getattr(res, "resolved_token_ids", None)
        except Exception:
            return None
        if raw_ids is not None:
            if isinstance(raw_ids, (str, bytes, bytearray, dict)):
                return None
            try:
                raw_list = list(raw_ids)
            except TypeError:
                return None
            resolved_set: set[int] = set()
            for item in raw_list:
                if isinstance(item, bool):
                    return None
                try:
                    value = int(item)
                except (TypeError, ValueError, OverflowError):
                    return None
                if value <= 0 or value in resolved_set:
                    return None
                resolved_set.add(value)
            if not resolved_set or not resolved_set.issubset(seen):
                return None
            return [token for token in requested if token in resolved_set]
        count = self._result_resolved_count(res)
        if count is None:
            if not allow_missing_count:
                return None
            if ignore_stale:
                pending_after = self._pending_token_set()
                if pending_after is None:
                    return None
                resolved = [
                    token for token in requested if token not in pending_after
                ]
                return resolved or None
            return list(requested)
        if count <= 0 or count > len(requested):
            return None
        if count == len(requested):
            return list(requested)
        pending_after = self._pending_token_set()
        if pending_after is None:
            return None
        gone = [token for token in requested if token not in pending_after]
        if len(gone) != count or not gone:
            return None
        return gone

    def _queue_learn_entries(
        self,
        candidates_by_token: dict[int, autopolicy.LearnedAllow],
        requested_tokens,
        res,
        *,
        ignore_stale: bool,
    ) -> None:
        """Remember learned candidates until AskRule delivery is confirmed."""
        if not candidates_by_token:
            return
        requested: list[int] = []
        seen: set[int] = set()
        for token in requested_tokens:
            if isinstance(token, bool):
                continue
            try:
                value = int(token)
            except (TypeError, ValueError, OverflowError):
                continue
            if value and value not in seen:
                seen.add(value)
                requested.append(value)
        if not requested:
            return
        rule = getattr(res, "rule", None)
        rules_payload = getattr(res, "rules", None) or ()
        if rule is None and not any(r is not None for r in rules_payload):
            for token in requested:
                self._pending_learn.pop(token, None)
                self._early_learn_confirm.pop(token, None)
            return
        resolved = self._resolved_token_ids(
            res,
            requested,
            allow_missing_count=True,
            ignore_stale=ignore_stale,
        )
        if not resolved:
            for token in requested:
                self._pending_learn.pop(token, None)
                self._early_learn_confirm.pop(token, None)
            return
        resolved_set = set(resolved)
        for token in requested:
            if token not in resolved_set:
                self._pending_learn.pop(token, None)
                self._early_learn_confirm.pop(token, None)
        for token in resolved:
            entry = candidates_by_token.get(token)
            if entry is None:
                continue
            early = self._early_learn_confirm.pop(token, None)
            if early is not None:
                early_rule = early.get("rule") if isinstance(early, dict) else None
                if not self._rule_is_allow_once(early_rule):
                    continue
                confirmed_peer = (
                    str(early.get("peer", "") or "").strip()
                    if isinstance(early, dict)
                    else ""
                )
                if (
                    entry.peer
                    and confirmed_peer
                    and confirmed_peer != entry.peer
                ):
                    continue
                try:
                    self._record_learned([entry])
                except Exception:
                    LOG.exception("could not record learned allow")
                continue
            self._pending_learn[token] = entry
        while len(self._pending_learn) > _AUTO_TOKEN_SUPPRESS_LIMIT:
            self._pending_learn.pop(next(iter(self._pending_learn)))

    def _trim_auto_tracking(self) -> None:
        while len(self._auto_tokens) > _AUTO_TOKEN_SUPPRESS_LIMIT:
            token = self._auto_tokens.pop()
            self._pending_auto_records.pop(token, None)
            self._pending_auto_peers.pop(token, None)
            self._auto_confirmed.pop(token, None)
        while len(self._pending_auto_records) > _AUTO_TOKEN_SUPPRESS_LIMIT:
            token = next(iter(self._pending_auto_records))
            self._pending_auto_records.pop(token, None)
            self._pending_auto_peers.pop(token, None)
            self._auto_confirmed.pop(token, None)
            self._auto_tokens.discard(token)

    def _apply_auto_policy(self) -> int:
        """Answer qualifying pending requests with a one-time Allow.

        Runs only when the user has explicitly enabled automatic decisions.
        Returns the number of paused AskRule tokens allowed.  Never creates a
        persistent rule and never overrides an existing Block permission.
        Audit records and log lines are committed only after the matching
        pending_confirmed event with an Allow+Once rule arrives.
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
        resolved = 0
        for group in group_pending(pending):
            peer = getattr(group.representative, "peer", None)
            if not peer and getattr(group, "group_key", None):
                peer = group.group_key[0]
            rules = self._rules_for_peer(peer)
            if rules is None:
                # Rules unavailable for this peer: fail closed and leave the
                # request waiting rather than assuming no Block permission.
                continue
            path_checker = None
            if not self._peer_is_local_unix(peer):
                # Standard-process trust relies on this machine's filesystem;
                # it is meaningless for a remote protection engine.
                path_checker = lambda _path: False
            conn = group.representative.connection
            try:
                decision = autopolicy.evaluate_connection(
                    conn,
                    self._auto_config,
                    rules=rules,
                    learned_keys=self._learned_key_set(peer),
                    path_checker=path_checker,
                    peer=str(peer or "").strip(),
                )
            except Exception:
                LOG.exception("automatic decision evaluation failed")
                continue
            if decision is None:
                continue
            try:
                tokens = [int(token) for token in group.tokens]
            except (TypeError, ValueError, OverflowError):
                continue
            if not tokens:
                continue
            live_set = self._pending_token_set()
            if live_set is None:
                continue
            tokens = [token for token in tokens if token in live_set]
            if not tokens:
                continue
            # Add to the suppression set before resolving: AskRule can wake
            # and emit pending_confirmed before resolve_pending() returns.
            for token in tokens:
                self._auto_tokens.add(token)
            self._trim_auto_tracking()
            try:
                res = self.service.resolve_pending(
                    tokens,
                    ACTION_ALLOW,
                    DURATION_ONCE,
                    scope="app",
                    ignore_stale=True,
                )
            except Exception:
                res = None
                LOG.exception("automatic allow failed for a pending group")
            if res is None or not getattr(res, "ok", False):
                self._discard_auto_tracking(tokens)
                continue
            resolved_tokens = self._resolved_token_ids(
                res,
                tokens,
                allow_missing_count=False,
                ignore_stale=True,
            )
            rule = getattr(res, "rule", None)
            if not resolved_tokens or rule is None:
                # Stale/empty or malformed success: never log or suppress it.
                self._discard_auto_tracking(tokens)
                continue
            resolved_set = set(resolved_tokens)
            self._agent_mark_resolved_result(res, resolved_tokens)
            for token in tokens:
                if token not in resolved_set:
                    self._auto_tokens.discard(token)
                    self._pending_auto_records.pop(token, None)
                    self._pending_auto_peers.pop(token, None)
                    self._auto_confirmed.pop(token, None)
            peer_text = str(peer or "").strip()
            for token in resolved_tokens:
                record = autopolicy.AutoRecord(
                    at=time.time(),
                    token=token,
                    tokens=(token,),
                    connection=clone(conn),
                    code=decision.code,
                    reason=decision.reason,
                )
                self._pending_auto_records[token] = record
                self._pending_auto_peers[token] = peer_text
                self._auto_tokens.add(token)
                if token in self._auto_confirmed:
                    try:
                        self._finalize_auto_token(token)
                    except Exception:
                        LOG.exception(
                            "could not finalize automatic decision record"
                        )
            self._trim_auto_tracking()
            resolved += len(resolved_tokens)
        if resolved:
            try:
                self._refresh_pending()
            except Exception:
                LOG.exception("error refreshing pending decisions after auto allow")
        return resolved

    def _learn_candidates_by_token(
        self, tokens
    ) -> dict[int, autopolicy.LearnedAllow]:
        if not (self._auto_config.enabled and self._auto_config.learn):
            return {}
        try:
            wanted = {int(token) for token in tokens}
        except (TypeError, ValueError, OverflowError):
            return {}
        if not wanted:
            return {}
        try:
            pending = self.service.pending_snapshot()
        except Exception:
            return {}
        existing_keys = self._learned_key_set()
        entries: dict[int, autopolicy.LearnedAllow] = {}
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
            peer = str(getattr(info, "peer", "") or "").strip()
            entry = autopolicy.learned_entry_for_connection(
                conn, app_label=label, peer=peer
            )
            if entry is None:
                continue
            if entry.key in existing_keys:
                continue
            entries[token] = entry
        return entries

    def _learn_candidates_for_tokens(self, tokens) -> list[autopolicy.LearnedAllow]:
        entries: list[autopolicy.LearnedAllow] = []
        seen: set = set()
        for entry in self._learn_candidates_by_token(tokens).values():
            if entry.key in seen:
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
            key=lambda e: (e.added_at, e.peer, e.app_key, e.destination),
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
        try:
            self.worker.set_lookups_enabled(not enabled)
        except Exception:
            pass
        self.settings.setValue("privacy/mask", enabled)
        self.settings.sync()
        self.mask_changed.emit(enabled)
        if self._agent_signal_enabled:
            self._agent_write_status()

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
        candidates: dict[int, autopolicy.LearnedAllow] = {}
        if learn and action == ACTION_ALLOW and duration == DURATION_ONCE:
            try:
                candidates = self._learn_candidates_by_token(token_list)
            except Exception:
                LOG.exception("could not collect learned allow candidates")
        if candidates:
            self._provisional_learn.update(candidates)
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
            for key in candidates:
                self._provisional_learn.pop(key, None)
            for token in token_list:
                try:
                    self._early_learn_confirm.pop(int(token), None)
                except (TypeError, ValueError, OverflowError):
                    pass
            return OperationResult(False, str(exc))
        if res.ok:
            self._agent_mark_resolved_result(
                res, token_list, ignore_stale=ignore_stale
            )
            # Remove the card/banner immediately; do not wait for the coalesced
            # timer or for the daemon RPC to finish returning.
            try:
                self._refresh_pending()
            except Exception:
                LOG.exception("error refreshing pending decisions")
            if candidates:
                try:
                    self._queue_learn_entries(
                        candidates,
                        token_list,
                        res,
                        ignore_stale=ignore_stale,
                    )
                except Exception:
                    LOG.exception("could not queue learned allow")
        else:
            for token in token_list:
                try:
                    self._early_learn_confirm.pop(int(token), None)
                except (TypeError, ValueError, OverflowError):
                    pass
        for key in candidates:
            self._provisional_learn.pop(key, None)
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
        fn = getattr(self.service, "resolve_pending_groups", None)
        if not callable(fn):
            # Compatibility fallback for lightweight test/controller
            # stand-ins: sequential resolution (no cross-group sharing).
            try:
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
                        return res
                    results.append(res)
            except Exception as exc:
                LOG.exception("resolve_pending_groups failed")
                return OperationResult(False, str(exc))
            combined = OperationResult(True, rule=results[0].rule if results else None)
            combined.resolved_tokens = sum(
                int(getattr(item, "resolved_tokens", 0) or 0)
                for item in results
            )
            combined_ids: list[int] = []
            for item in results:
                ids = getattr(item, "resolved_token_ids", None)
                if isinstance(ids, (list, tuple)):
                    for token in ids:
                        try:
                            value = int(token)
                        except (TypeError, ValueError, OverflowError):
                            continue
                        if value and value not in combined_ids:
                            combined_ids.append(value)
            if combined_ids:
                combined.resolved_token_ids = combined_ids
            combined.resolved_groups = len(results)
            combined.rules = [item.rule for item in results if item.rule is not None]
            return combined
        candidates: dict[int, autopolicy.LearnedAllow] = {}
        if learn and action == ACTION_ALLOW and duration == DURATION_ONCE:
            try:
                for group_tokens in groups_in:
                    candidates.update(
                        self._learn_candidates_by_token(group_tokens)
                    )
            except Exception:
                LOG.exception("could not collect learned allow candidates")
        all_tokens = [token for group_tokens in groups_in for token in group_tokens]
        if candidates:
            self._provisional_learn.update(candidates)
        try:
            res = fn(
                groups_in,
                action,
                duration,
                scope=scope,
                ignore_stale=ignore_stale,
            )
        except Exception as exc:
            LOG.exception("resolve_pending_groups failed")
            for key in candidates:
                self._provisional_learn.pop(key, None)
            for token in all_tokens:
                try:
                    self._early_learn_confirm.pop(int(token), None)
                except (TypeError, ValueError, OverflowError):
                    pass
            return OperationResult(False, str(exc))
        if res.ok:
            self._agent_mark_resolved_result(
                res, all_tokens, ignore_stale=ignore_stale
            )
            try:
                self._refresh_pending()
            except Exception:
                LOG.exception("error refreshing pending decisions")
            if candidates:
                try:
                    self._queue_learn_entries(
                        candidates,
                        all_tokens,
                        res,
                        ignore_stale=ignore_stale,
                    )
                except Exception:
                    LOG.exception("could not queue learned allow")
        else:
            for token in all_tokens:
                try:
                    self._early_learn_confirm.pop(int(token), None)
                except (TypeError, ValueError, OverflowError):
                    pass
        for key in candidates:
            self._provisional_learn.pop(key, None)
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
        # Every version of a versioned app is one app here.
        ident = any_version_pattern(ident) or ident
        out = []
        for rule in rules:
            if not is_app_wide_rule(rule):
                continue
            rule_app = app_identifier_for_rule(rule)
            if (any_version_pattern(rule_app) or rule_app) == ident:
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
        pattern = any_version_pattern(ident)
        if pattern and pattern == ident:
            ident = newest_version_path(pattern)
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
                pattern = any_version_pattern(app_identifier)
                # Never turn a one-version permission into the lasting one.
                target = self._canonical_app_rule(
                    [r for r in app_rules if app_identifier_for_rule(r) == pattern]
                    if pattern
                    else app_rules
                )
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
                    process_path=pattern or app_identifier,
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
                    # Only a versioned app can have other rules at this point.
                    disabled = []
                    for other in app_rules:
                        if not other.enabled or (
                            (other.action == ACTION_ALLOW)
                            == (action == ACTION_ALLOW)
                        ):
                            continue
                        toggle = self.service.toggle_rule(other, False)
                        if not toggle.ok:
                            for done in disabled:
                                self.service.restore_rule(done)
                            self.service.delete_rule(rule.name)
                            return toggle
                        disabled.append(clone(other))
                    res.previous_rule = None
                    try:
                        res.previous_rules = previous_rules
                    except Exception:
                        pass
                return res

        self._run_async(fn, callback)
