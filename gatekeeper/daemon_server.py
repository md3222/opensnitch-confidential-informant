"""gRPC UI service implementing the five OpenSnitch UIServicer RPCs.

Design rules from PLAN.md:
  * Never reuse stock ``UIService``/``PromptDialog`` (silent DefaultAction
    rewrite, countdown auto-decision).
  * ``Subscribe`` passes the daemon's ClientConfig through unchanged.
  * ``AskRule`` waits on a ``threading.Event`` with no timeout until an
    explicit user decision; context cancellation removes the prompt and
    returns ``None``.  No timer/default decision exists anywhere here.
  * Rule changes are sent as Notifications and only reflected in local state
    after a matching NotificationReply with code OK arrives.
  * Unix socket is user-owned, mode 0640, with stale-socket verification and
    a single-instance lock.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import logging
import os
import queue
import socket
import stat
import threading
import time
from concurrent import futures
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

import grpc

from .proto_bridge import (
    ACTIONS,
    DURATION_ONCE,
    DURATION_TIMED,
    UI_DURATIONS,
    clone,
    ui_pb2,
    ui_pb2_grpc,
)
from .rules import (
    SCOPE_APP,
    build_rule,
    delete_stub,
    normalize_domain,
    rule_sentence,
    with_enabled,
)

LOG = logging.getLogger("gatekeeper.core")

DEFAULT_SOCKET_URI = "unix:///tmp/osui.sock"
DEFAULT_NOTIFICATION_TIMEOUT = 15.0
MAX_GRPC_MESSAGE_BYTES = 4 * 1024 * 1024
DEFAULT_GRPC_WORKERS = 64


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class SocketSetupError(RuntimeError):
    pass


class AlreadyRunningError(SocketSetupError):
    pass


# ---------------------------------------------------------------------------
# Dataclasses exposed to the UI / tests
# ---------------------------------------------------------------------------


@dataclass
class PendingInfo:
    token: int
    peer: str
    connection: object  # ui_pb2.Connection (deep copy)
    created: float
    group_key: tuple

    @property
    def process_path(self) -> str:
        return str(getattr(self.connection, "process_path", "") or "")

    @property
    def dst_host(self) -> str:
        return str(getattr(self.connection, "dst_host", "") or "")

    @property
    def dst_ip(self) -> str:
        return str(getattr(self.connection, "dst_ip", "") or "")

    @property
    def dst_port(self) -> int:
        return int(getattr(self.connection, "dst_port", 0) or 0)

    @property
    def protocol(self) -> str:
        return str(getattr(self.connection, "protocol", "") or "")

    def group_key_dict(self) -> dict:
        return {
            "peer": self.peer,
            "process_path": self.process_path,
            "dst_host": normalize_domain(self.dst_host),
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
        }


@dataclass
class MissedInfo:
    token: int
    peer: str
    connection: object
    missed_at: float
    reason: str
    group_key: tuple


@dataclass
class ReplyWaiter:
    event: threading.Event = field(default_factory=threading.Event)
    reply: object | None = None
    error: str | None = None


@dataclass
class OperationResult:
    ok: bool
    error: str | None = None
    rule: object | None = None
    previous_rule: object | None = None


@dataclass
class _PendingEntry:
    token: int
    peer: str
    connection: object
    created: float
    group_key: tuple
    event: threading.Event
    decision: object | None = None
    resolved: bool = False
    cancelled: bool = False


@dataclass
class _NodeState:
    peer: str
    config: object | None = None
    subscribed: bool = False
    online: bool = False
    firewall_running: bool = False
    connected_at: float = 0.0
    subscribed_at: float = 0.0
    last_ping: float = 0.0
    last_seen: float = 0.0
    rules: list = field(default_factory=list)
    notify_queue: "queue.Queue" = field(default_factory=queue.Queue)
    pending_replies: dict = field(default_factory=dict)
    stream_id: int = 0
    stream_close_event: threading.Event | None = None


# ---------------------------------------------------------------------------
# Socket / single-instance helpers
# ---------------------------------------------------------------------------


def socket_path_from_uri(uri: str) -> str:
    uri = (uri or "").strip()
    if uri.startswith("unix://"):
        path = uri[len("unix://") :]
    elif uri.startswith("unix:"):
        path = uri[len("unix:") :]
    else:
        raise SocketSetupError(
            "Gatekeeper only supports a local unix socket (unix:///path); "
            f"refusing {uri!r}"
        )
    if not path or not path.startswith("/"):
        raise SocketSetupError(f"Invalid unix socket path: {uri!r}")
    return path


def socket_uri_from_path(path: str) -> str:
    return "unix://" + path


def _lock_path_for_socket(path: str) -> str:
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isdir(base):
        base = os.path.join(os.path.expanduser("~"), ".cache", "gatekeeper")
    else:
        base = os.path.join(base, "gatekeeper")
    digest = hashlib.sha256(path.encode("utf-8", "replace")).hexdigest()[:16]
    return os.path.join(base, f"instance-{digest}.lock")


class InstanceLock:
    """Advisory lock preventing two Gatekeeper UIs for the same socket."""

    def __init__(self, path: str):
        self.socket_path = path
        self.lock_path = _lock_path_for_socket(path)
        self._fd: int | None = None

    def acquire(self) -> "InstanceLock":
        lock_dir = os.path.dirname(self.lock_path)
        os.makedirs(lock_dir, mode=0o700, exist_ok=True)
        try:
            st_dir = os.lstat(lock_dir)
        except OSError as exc:
            raise SocketSetupError(f"Cannot inspect lock directory {lock_dir}: {exc}") from exc
        if (
            not stat.S_ISDIR(st_dir.st_mode)
            or st_dir.st_uid != os.getuid()
        ):
            raise SocketSetupError(
                f"Lock directory {lock_dir} is not a user-owned directory; refusing to use it"
            )
        try:
            os.chmod(lock_dir, 0o700)
        except OSError:
            pass
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise SocketSetupError(
                f"Cannot open lock file {self.lock_path}: {exc}"
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
                raise SocketSetupError(
                    f"Lock file {self.lock_path} is not a regular user-owned file"
                )
            try:
                os.chmod(self.lock_path, 0o600)
            except OSError:
                pass
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN):
                    raise AlreadyRunningError(
                        "Gatekeeper is already running for this socket "
                        f"({self.socket_path})."
                    ) from exc
                raise
        except Exception:
            os.close(fd)
            raise
        try:
            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        except OSError:
            pass
        self._fd = fd
        return self

    def release(self) -> None:
        if self._fd is not None:
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


def _unix_socket_is_live(path: str) -> bool:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(0.5)
    try:
        probe.connect(path)
        return True
    except ConnectionRefusedError:
        return False
    except FileNotFoundError:
        return False
    except PermissionError:
        # The file exists but we cannot probe it.  Never delete a socket we
        # cannot verify is stale.
        raise SocketSetupError(
            f"Cannot probe existing socket {path}: not accessible (not permitted); refusing to remove it"
        )
    except OSError as exc:
        if exc.errno in (errno.ECONNREFUSED, errno.ENOENT):
            return False
        raise SocketSetupError(f"Cannot probe existing socket {path}: {exc}") from exc
    finally:
        probe.close()


def prepare_socket_path(path: str) -> None:
    """Verify/remove a stale unix socket; refuse active or foreign files."""
    if not os.path.lexists(path):
        return
    st = os.lstat(path)
    if not stat.S_ISSOCK(st.st_mode):
        raise SocketSetupError(
            f"{path} exists and is not a socket; refusing to remove it"
        )
    uid = os.getuid()
    if st.st_uid != uid:
        raise SocketSetupError(
            f"Existing socket {path} is owned by uid {st.st_uid}, not you (uid {uid}); "
            "refusing to remove it"
        )
    if _unix_socket_is_live(path):
        raise AlreadyRunningError(
            f"Another firewall UI is already listening on {path}."
        )
    # Stale socket owned by us: remove it.  Re-check identity just before so a
    # replacement race cannot make us delete a different file/socket.
    st2 = os.lstat(path)
    if (
        st2.st_uid != uid
        or not stat.S_ISSOCK(st2.st_mode)
        or (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino)
    ):
        raise SocketSetupError(f"Socket {path} changed while checking; refusing to remove it")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise SocketSetupError(f"Cannot remove stale socket {path}: {exc}") from exc


# ---------------------------------------------------------------------------
# Core service
# ---------------------------------------------------------------------------


class GatekeeperService(ui_pb2_grpc.UIServicer):
    """Implements protocol.UI without any stock UI inheritance."""

    def __init__(self, event_sink: Callable[[str, object], None] | None = None):
        super().__init__()
        self._lock = threading.RLock()
        # Rule mutations for the same (peer, rule name) are serialized while
        # unrelated rule changes may still be in flight concurrently. This
        # prevents stale toggle/delete snapshots from overwriting newer state.
        self._rule_locks_guard = threading.Lock()
        self._rule_locks: dict[tuple[str, str], threading.Lock] = {}
        self._mutation_lock = threading.RLock()
        self._event_sink = event_sink
        self._nodes: dict[str, _NodeState] = {}
        self._primary_peer: str | None = None
        self._pending: dict[int, _PendingEntry] = {}
        self._missed: list[MissedInfo] = []
        self._reserved_rule_names: set[str] = set()
        self._next_token = 1
        self._next_stream_id = 1
        self._last_notification_id = 0
        self._shutting_down = False
        # Telemetry for tests/debugging.
        self._ask_count = 0

    # -- event plumbing ----------------------------------------------------

    def _emit(self, name: str, payload: object) -> None:
        sink = self._event_sink
        if sink is None:
            return
        try:
            sink(name, payload)
        except Exception:  # never let UI callback errors break RPCs
            LOG.exception("event sink failed for %s", name)

    # -- snapshots ---------------------------------------------------------

    def _peer_of(self, context) -> str:
        try:
            peer = context.peer()
        except Exception:
            peer = ""
        return peer or "local"

    def _node_summary(self, node: _NodeState) -> dict:
        return {
            "peer": node.peer,
            "name": str(getattr(node.config, "name", "") or "") if node.config else "",
            "version": str(getattr(node.config, "version", "") or "") if node.config else "",
            "online": bool(node.online),
            "subscribed": bool(node.subscribed),
            "firewall_running": bool(node.firewall_running),
            "connected_at": node.connected_at,
            "subscribed_at": node.subscribed_at,
            "last_ping": node.last_ping,
            "last_seen": node.last_seen,
            "rules_count": len(node.rules),
            "is_local": node.peer.startswith("unix"),
        }

    def node_snapshots(self) -> list[dict]:
        with self._lock:
            return [self._node_summary(n) for n in self._nodes.values()]

    def primary_peer(self) -> str | None:
        with self._lock:
            return self._select_peer_locked(None)

    def _select_peer_locked(self, peer: str | None) -> str | None:
        if peer and peer in self._nodes:
            return peer
        if peer is None:
            # Prefer an online local node, then any online node, then a
            # subscribed node, then the most recently seen node.
            nodes = list(self._nodes.values())
            if not nodes:
                return None

            def rank(n: _NodeState):
                return (
                    1 if n.online else 0,
                    1 if n.peer.startswith("unix") else 0,
                    1 if n.subscribed else 0,
                    max(n.last_seen, n.subscribed_at, n.connected_at),
                )

            return max(nodes, key=rank).peer
        return None

    def is_protected(self) -> bool:
        with self._lock:
            return any(n.online and n.firewall_running for n in self._nodes.values())

    def primary_status(self) -> dict:
        with self._lock:
            peer = self._select_peer_locked(None)
            if peer is None:
                return {
                    "connected": False,
                    "protected": False,
                    "peer": None,
                    "subscribed": False,
                    "name": "",
                    "version": "",
                    "firewall_running": False,
                    "is_firewall_running_field": False,
                    "rules": [],
                    "config": "",
                }
            node = self._nodes[peer]
            return {
                "connected": bool(node.online),
                "protected": bool(node.online and node.firewall_running),
                "peer": node.peer,
                "subscribed": bool(node.subscribed),
                "name": str(getattr(node.config, "name", "") or "") if node.config else "",
                "version": str(getattr(node.config, "version", "") or "") if node.config else "",
                "firewall_running": bool(node.online and node.firewall_running),
                "rules": [clone(r) for r in node.rules],
                "config": str(getattr(node.config, "config", "") or "") if node.config else "",
                "is_firewall_running_field": bool(
                    getattr(node.config, "isFirewallRunning", False) if node.config else False
                ),
            }

    def get_rules(self, peer: str | None = None) -> list:
        with self._lock:
            p = self._select_peer_locked(peer)
            if p is None:
                return []
            return [clone(r) for r in self._nodes[p].rules]

    def get_missed(self) -> list[MissedInfo]:
        with self._lock:
            return [
                MissedInfo(
                    token=m.token,
                    peer=m.peer,
                    connection=clone(m.connection),
                    missed_at=m.missed_at,
                    reason=m.reason,
                    group_key=m.group_key,
                )
                for m in self._missed
            ]

    def _pending_info(self, entry: _PendingEntry) -> PendingInfo:
        return PendingInfo(
            token=entry.token,
            peer=entry.peer,
            connection=clone(entry.connection),
            created=entry.created,
            group_key=entry.group_key,
        )

    def pending_snapshot(self) -> list[PendingInfo]:
        with self._lock:
            entries = sorted(self._pending.values(), key=lambda e: (e.created, e.token))
            return [self._pending_info(e) for e in entries]

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    # -- RPC: Ping ---------------------------------------------------------

    def Ping(self, request, context):
        peer = self._peer_of(context)
        now = time.time()
        with self._lock:
            node = self._nodes.get(peer)
            if node is not None:
                node.last_ping = now
                node.last_seen = now
        payload = {"peer": peer, "time": now, "id": int(request.id)}
        try:
            if hasattr(request, "HasField") and request.HasField("stats"):
                payload["stats"] = clone(request.stats)
                payload["daemon_version"] = str(request.stats.daemon_version)
            elif getattr(request, "stats", None) is not None:
                payload["stats"] = clone(request.stats)
                payload["daemon_version"] = str(request.stats.daemon_version)
        except Exception:
            pass
        self._emit("ping", payload)
        return ui_pb2.PingReply(id=request.id)

    # -- RPC: Subscribe ----------------------------------------------------

    def Subscribe(self, node_config, context):
        peer = self._peer_of(context)
        now = time.time()
        # Pass-through: return an exact serialized deep copy of the daemon's
        # config.  We never rewrite DefaultAction or any other field.
        response = clone(node_config)
        with self._lock:
            node = self._nodes.get(peer)
            if node is None:
                node = _NodeState(peer=peer)
                self._nodes[peer] = node
            node.config = clone(node_config)
            node.rules = [clone(r) for r in node_config.rules]
            node.firewall_running = bool(node_config.isFirewallRunning)
            node.subscribed = True
            node.connected_at = now
            node.subscribed_at = now
            node.last_seen = now
            summary = self._node_summary(node)
            rules = [clone(r) for r in node.rules]
        LOG.info(
            "node subscribed: peer=%s name=%s version=%s firewall_running=%s rules=%d",
            peer,
            summary["name"],
            summary["version"],
            summary["firewall_running"],
            len(rules),
        )
        self._emit("node_subscribed", summary)
        self._emit("rules_changed", {"peer": peer, "rules": rules})
        self._emit("status_changed", self.primary_status())
        return response

    # -- RPC: Notifications ------------------------------------------------

    def Notifications(self, request_iterator, context):
        peer = self._peer_of(context)
        with self._lock:
            node = self._nodes.get(peer)
            if node is None:
                node = _NodeState(peer=peer)
                self._nodes[peer] = node
            self._next_stream_id += 1
            stream_id = self._next_stream_id
            old_close = node.stream_close_event
            old_queue = node.notify_queue
            old_waiters = list(node.pending_replies.values())
            node.pending_replies.clear()
            node.stream_id = stream_id
            close_event = threading.Event()
            node.stream_close_event = close_event
            my_queue: "queue.Queue" = queue.Queue()
            node.notify_queue = my_queue
            node.online = True
            node.last_seen = time.time()
            summary = self._node_summary(node)
        if old_close is not None:
            old_close.set()
        # Wake the old stream's generator and fail its reply waiters; it must
        # never consume notifications intended for the new stream.
        try:
            old_queue.put(None)
        except Exception:
            pass
        with self._lock:
            for waiter in old_waiters:
                waiter.error = "Protection engine reconnected before replying"
                waiter.event.set()
        LOG.info("node notifications stream online: peer=%s", peer)
        self._emit("node_online", summary)
        self._emit("status_changed", self.primary_status())
        reader = threading.Thread(
            target=self._read_notification_replies,
            args=(node, stream_id, request_iterator, close_event, my_queue),
            name=f"gatekeeper-notif-reader-{peer}",
            daemon=True,
        )
        reader.start()

        def _on_context_done():
            close_event.set()
            try:
                my_queue.put(None)
            except Exception:
                pass
            self._finish_stream(node, stream_id)

        try:
            context.add_callback(_on_context_done)
        except Exception:
            pass

        try:
            while not close_event.is_set():
                try:
                    item = my_queue.get(timeout=0.25)
                except queue.Empty:
                    if not self._context_active(context):
                        break
                    continue
                if close_event.is_set():
                    break
                if item is None:
                    if close_event.is_set():
                        break
                    continue
                yield item
        finally:
            close_event.set()
            self._finish_stream(node, stream_id)

    def _context_active(self, context) -> bool:
        try:
            return bool(context.is_active())
        except Exception:
            return True

    def _read_notification_replies(
        self, node, stream_id, request_iterator, close_event, stream_queue
    ):
        try:
            for reply in request_iterator:
                if reply is None:
                    continue
                if close_event.is_set():
                    break
                with self._lock:
                    if node.stream_id != stream_id:
                        break
                    waiter = node.pending_replies.pop(int(reply.id), None)
                    if waiter is not None:
                        # Deliver the reply while holding the lock so a
                        # concurrent send_notification timeout cannot observe
                        # a popped waiter with no reply.
                        waiter.reply = clone(reply)
                        waiter.event.set()
        except grpc.RpcError:
            pass
        except Exception:
            LOG.exception("notification reply reader failed")
        finally:
            close_event.set()
            try:
                stream_queue.put(None)
            except Exception:
                pass
            self._finish_stream(node, stream_id)

    def _finish_stream(self, node: _NodeState, stream_id: int) -> None:
        fail_waiters: list[ReplyWaiter] = []
        emit_offline = False
        with self._lock:
            if node.stream_id != stream_id or not node.online:
                return
            node.online = False
            node.stream_close_event = None
            fail_waiters = list(node.pending_replies.values())
            node.pending_replies.clear()
            for waiter in fail_waiters:
                waiter.error = "Protection engine disconnected before replying"
                waiter.event.set()
            emit_offline = True
            summary = self._node_summary(node)
        if emit_offline:
            LOG.info("node notifications stream offline: peer=%s", node.peer)
            self._emit("node_offline", summary)
            self._emit("status_changed", self.primary_status())

    # -- reply correlation -------------------------------------------------

    def _next_notification_id_locked(self) -> int:
        candidate = int(time.time() * 1_000_000)
        if candidate <= self._last_notification_id:
            candidate = self._last_notification_id + 1
        self._last_notification_id = candidate
        return candidate

    def send_notification(
        self,
        notification,
        peer: str | None = None,
        timeout: float = DEFAULT_NOTIFICATION_TIMEOUT,
    ) -> OperationResult:
        """Send a Notification to the daemon and wait for its matching reply."""
        notif = clone(notification)
        waiter = ReplyWaiter()
        with self._lock:
            if self._shutting_down:
                return OperationResult(False, "Gatekeeper is shutting down")
            target = self._select_peer_locked(peer)
            if target is None:
                return OperationResult(False, "Protection engine is not connected")
            node = self._nodes[target]
            if not node.online:
                return OperationResult(False, "Protection engine is not connected")
            notif.id = self._next_notification_id_locked()
            node.pending_replies[int(notif.id)] = waiter
            node.notify_queue.put(notif)
        notified = waiter.event.wait(timeout)
        with self._lock:
            node.pending_replies.pop(int(notif.id), None)
        # A reply may have arrived between wait() timing out and removing the
        # waiter; process it if so.
        if not notified and waiter.reply is not None:
            notified = True
        if not notified:
            return OperationResult(False, "No confirmation from protection service")
        if waiter.error:
            return OperationResult(False, waiter.error)
        reply = waiter.reply
        if reply is None:
            return OperationResult(False, "Protection service sent an empty reply")
        if int(reply.code) == int(ui_pb2.OK):
            return OperationResult(True)
        detail = str(getattr(reply, "data", "") or "").strip()
        return OperationResult(False, detail or "The protection service did not apply the change")

    # -- rule operations ---------------------------------------------------

    def _update_rule_cache_locked(self, peer: str, rule, *, replace: bool = True) -> None:
        node = self._nodes.get(peer)
        if node is None:
            return
        existing_idx = next((i for i, r in enumerate(node.rules) if r.name == rule.name), None)
        if existing_idx is not None:
            node.rules[existing_idx] = clone(rule)
        elif not replace:
            return
        else:
            node.rules.append(clone(rule))

    def _rules_payload_locked(self, peer: str) -> dict:
        node = self._nodes.get(peer)
        return {
            "peer": peer,
            "rules": [clone(r) for r in (node.rules if node else [])],
        }

    def add_rule(self, rule, peer: str | None = None, allow_timed: bool = False) -> OperationResult:
        return self._change_rule(rule, peer=peer, allow_timed=allow_timed)

    def edit_rule(self, rule, peer: str | None = None) -> OperationResult:
        return self._change_rule(rule, peer=peer, allow_timed=False)

    def _rule_lock_for(self, peer: str, name: str) -> threading.Lock:
        key = (peer, name)
        with self._rule_locks_guard:
            lock = self._rule_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._rule_locks[key] = lock
            return lock

    def _change_rule(self, rule, peer: str | None = None, allow_timed: bool = False) -> OperationResult:
        if not getattr(rule, "name", ""):
            return OperationResult(False, "Rule has no name")
        if getattr(rule, "action", "") not in ACTIONS:
            return OperationResult(False, f"Unsupported action: {getattr(rule, 'action', '')!r}")
        allowed_durations = UI_DURATIONS + (DURATION_TIMED if allow_timed else ())
        if rule.duration not in allowed_durations:
            return OperationResult(False, f"Unsupported duration: {rule.duration!r}")
        payload = clone(rule)
        notif = ui_pb2.Notification(type=ui_pb2.CHANGE_RULE, rules=[payload])
        with self._lock:
            target = self._select_peer_locked(peer)
        if target is None:
            return OperationResult(False, "Protection engine is not connected")
        with self._rule_lock_for(target, payload.name):
            res = self.send_notification(notif, peer=target)
            if not res.ok:
                return res
            with self._lock:
                self._update_rule_cache_locked(target, payload)
                payload_info = self._rules_payload_locked(target)
            self._emit("rules_changed", payload_info)
            return OperationResult(True, rule=clone(payload))

    @staticmethod
    def _rule_name(rule_or_name) -> str:
        return rule_or_name if isinstance(rule_or_name, str) else rule_or_name.name

    def toggle_rule(self, rule_or_name, enabled: bool, peer: str | None = None) -> OperationResult:
        name = self._rule_name(rule_or_name)
        with self._lock:
            target = self._select_peer_locked(peer)
        if target is None:
            return OperationResult(False, "Protection engine is not connected")
        with self._rule_lock_for(target, name):
            with self._lock:
                node = self._nodes[target]
                current = next((r for r in node.rules if r.name == name), None)
                if current is None:
                    return OperationResult(False, f"Permission {name!r} not found")
                full = with_enabled(current, enabled)
            notif = ui_pb2.Notification(
                type=ui_pb2.ENABLE_RULE if enabled else ui_pb2.DISABLE_RULE,
                rules=[clone(full)],
            )
            res = self.send_notification(notif, peer=target)
            if not res.ok:
                return res
            with self._lock:
                self._update_rule_cache_locked(target, full)
                payload_info = self._rules_payload_locked(target)
            self._emit("rules_changed", payload_info)
            return OperationResult(True, rule=clone(full))

    def delete_rule(self, rule_or_name, peer: str | None = None) -> OperationResult:
        name = self._rule_name(rule_or_name)
        requested_rule = None if isinstance(rule_or_name, str) else clone(rule_or_name)
        with self._lock:
            target = self._select_peer_locked(peer)
        if target is None:
            return OperationResult(False, "Protection engine is not connected")
        with self._rule_lock_for(target, name):
            with self._lock:
                node = self._nodes[target]
                current = next((r for r in node.rules if r.name == name), None)
                full = clone(current) if current is not None else requested_rule
            notif = ui_pb2.Notification(type=ui_pb2.DELETE_RULE, rules=[delete_stub(name)])
            res = self.send_notification(notif, peer=target)
            if not res.ok:
                return res
            with self._lock:
                node2 = self._nodes.get(target)
                if node2 is not None:
                    node2.rules = [r for r in node2.rules if r.name != name]
                payload_info = self._rules_payload_locked(target)
            self._emit("rules_changed", payload_info)
            return OperationResult(True, rule=full)

    def restore_rule(self, rule, peer: str | None = None) -> OperationResult:
        return self._change_rule(rule, peer=peer, allow_timed=True)

    def set_interception(self, enabled: bool, peer: str | None = None) -> OperationResult:
        with self._mutation_lock:
            with self._lock:
                target = self._select_peer_locked(peer)
            if target is None:
                return OperationResult(False, "Protection engine is not connected")
            notif = ui_pb2.Notification(
                type=ui_pb2.ENABLE_INTERCEPTION if enabled else ui_pb2.DISABLE_INTERCEPTION,
            )
            res = self.send_notification(notif, peer=target)
            if not res.ok:
                return res
            with self._lock:
                node = self._nodes.get(target)
                if node is not None:
                    node.firewall_running = bool(enabled)
                status = self.primary_status()
            self._emit("status_changed", status)
            return OperationResult(True)

    # -- RPC: AskRule / pending queue -------------------------------------

    @staticmethod
    def _connection_identity(connection) -> str:
        path = str(getattr(connection, "process_path", "") or "").strip()
        if path:
            return path
        try:
            args = [
                str(a)
                for a in (getattr(connection, "process_args", []) or [])
                if str(a)
            ]
        except Exception:
            args = []
        if args:
            return " ".join(args)
        cmd = str(getattr(connection, "process_command", "") or "").strip()
        if cmd:
            return cmd
        pid = int(getattr(connection, "process_id", 0) or 0)
        if pid:
            return f"pid:{pid}"
        return ""

    def AskRule(self, request, context):
        peer = self._peer_of(context)
        created = time.time()
        connection = clone(request)
        group_key = (
            peer,
            self._connection_identity(connection),
            int(getattr(connection, "user_id", 0) or 0),
            normalize_domain(str(connection.dst_host or "")),
            str(connection.dst_ip or ""),
            int(connection.dst_port or 0),
            str(connection.protocol or "").lower(),
        )
        with self._lock:
            token = self._next_token
            self._next_token += 1
            self._ask_count += 1
            if self._shutting_down:
                return None
            entry = _PendingEntry(
                token=token,
                peer=peer,
                connection=connection,
                created=created,
                group_key=group_key,
                event=threading.Event(),
            )
            self._pending[token] = entry
            info = self._pending_info(entry)
            node = self._nodes.get(peer)
            if node is not None:
                node.last_seen = created
        self._emit("pending_added", info)

        def on_context_done():
            # RPC cancelled/closed before (or after) a decision.  If it is
            # still pending, remove it and keep it as a missed request; never
            # manufacture a decision.
            removed_info = None
            missed_payload = None
            with self._lock:
                cur = self._pending.pop(token, None)
                if cur is not None:
                    cur.cancelled = True
                    cur.event.set()
                    missed = MissedInfo(
                        token=cur.token,
                        peer=cur.peer,
                        connection=clone(cur.connection),
                        missed_at=time.time(),
                        reason="cancelled",
                        group_key=cur.group_key,
                    )
                    self._missed.append(missed)
                    if len(self._missed) > 50:
                        self._missed = self._missed[-50:]
                    removed_info = self._pending_info(cur)
                    missed_payload = [clone(m.connection) for m in self._missed]
            if removed_info is not None:
                self._emit(
                    "pending_removed",
                    {"token": token, "reason": "cancelled", "entry": removed_info, "missed": True},
                )
                self._emit("missed_changed", missed_payload)

        callback_registered = False
        try:
            callback_registered = bool(context.add_callback(on_context_done))
        except Exception:
            callback_registered = False
        if not callback_registered or not self._context_active(context):
            # The RPC was already cancelled before/while registering the
            # callback; clean up immediately rather than waiting forever.
            on_context_done()
            return None

        # The core requirement: wait indefinitely for an explicit decision.
        # There is intentionally no timeout, countdown or default here.
        entry.event.wait()

        with self._lock:
            decided = entry.decision is not None and not entry.cancelled
            rule = clone(entry.decision) if decided else None
        if rule is None:
            with self._lock:
                self._reserved_rule_names.discard(
                    str(getattr(entry, "decision", None).name) if entry.decision is not None else ""
                )
            return None
        if not self._context_active(context):
            # Decision was made but the daemon cancelled the RPC before we
            # could return it.  Do not persist/update UI; record as missed.
            with self._lock:
                self._reserved_rule_names.discard(rule.name)
                self._missed.append(
                    MissedInfo(
                        token=token,
                        peer=peer,
                        connection=clone(connection),
                        missed_at=time.time(),
                        reason="cancelled",
                        group_key=group_key,
                    )
                )
                if len(self._missed) > 50:
                    self._missed = self._missed[-50:]
            missed_payload = [clone(m.connection) for m in self.get_missed()]
            self._emit("missed_changed", missed_payload)
            return None
        # AskRule returns the rule directly; daemon applies/persists it.  Do
        # NOT send CHANGE_RULE for it.  Reflect non-once decisions in local
        # state now that the RPC actually returned.
        if rule.duration != DURATION_ONCE:
            changed = False
            payload_info = None
            with self._lock:
                node = self._nodes.get(peer)
                if node is not None:
                    self._update_rule_cache_locked(peer, rule)
                    payload_info = self._rules_payload_locked(peer)
                    changed = True
            if changed:
                self._emit("rules_changed", payload_info)
        with self._lock:
            # For persistent rules the cache now contains the name; for
            # one-shot rules the name was never persisted.
            self._reserved_rule_names.discard(rule.name)
        # Confirm only after the RPC was verified active; the UI uses this to
        # show the success toast/undo instead of assuming the daemon applied it.
        self._emit(
            "pending_confirmed",
            {"peer": peer, "token": token, "rule": clone(rule)},
        )
        return rule

    def resolve_pending(
        self,
        tokens: Iterable[int],
        action: str,
        duration: str,
        scope: str = SCOPE_APP,
    ) -> OperationResult:
        """Resolve one pending group with an explicit user decision.

        Returns the rule that will be returned to the daemon for the pending
        RPCs.  No notification is sent: AskRule itself carries the rule back.
        """
        token_list = sorted(set(int(t) for t in tokens))
        with self._lock:
            if not token_list or any(t not in self._pending for t in token_list):
                return OperationResult(False, "That request is no longer waiting")
            entries = [self._pending[t] for t in token_list]
            peers = {e.peer for e in entries}
            group_keys = {e.group_key for e in entries}
            if len(peers) != 1 or len(group_keys) != 1:
                return OperationResult(
                    False,
                    "Those requests belong to different pending groups; decide them separately",
                )
            first = min(entries, key=lambda e: (e.created, e.token))
            peer = first.peer
            node = self._nodes.get(peer)
            existing_names = [r.name for r in node.rules] if node else []
            # Include names already promised to other in-flight decisions:
            # AskRule threads update the rule cache only after their RPC
            # returns, so two quick decisions for the same app would otherwise
            # generate the same rule name.
            existing_names = sorted(set(existing_names) | self._reserved_rule_names)
            try:
                rule = build_rule(
                    first.connection,
                    action,
                    duration,
                    scope=scope,
                    existing_names=existing_names,
                )
            except ValueError as exc:
                return OperationResult(False, str(exc))
            self._reserved_rule_names.add(rule.name)
            removed = []
            for entry in entries:
                self._pending.pop(entry.token, None)
                entry.decision = clone(rule)
                entry.resolved = True
                entry.event.set()
                removed.append(self._pending_info(entry))
        for info in removed:
            self._emit(
                "pending_removed",
                {"token": info.token, "reason": "decided", "entry": info, "missed": False},
            )
        return OperationResult(True, rule=rule)

    # -- RPC: PostAlert ----------------------------------------------------

    def PostAlert(self, alert, context):
        peer = self._peer_of(context)
        self._emit("alert", {"peer": peer, "alert": clone(alert), "time": time.time()})
        return ui_pb2.MsgResponse(id=0)

    # -- shutdown ----------------------------------------------------------

    def shutdown(self) -> None:
        waiters: list[ReplyWaiter] = []
        entries: list[_PendingEntry] = []
        nodes: list[_NodeState] = []
        with self._lock:
            if self._shutting_down:
                return
            self._shutting_down = True
            entries = list(self._pending.values())
            self._pending.clear()
            for entry in entries:
                entry.cancelled = True
                entry.event.set()
            for node in self._nodes.values():
                waiters.extend(node.pending_replies.values())
                node.pending_replies.clear()
                close_event = node.stream_close_event
                if close_event is not None:
                    close_event.set()
                node.notify_queue.put(None)
                nodes.append(node)
        for waiter in waiters:
            waiter.error = "Gatekeeper is shutting down"
            waiter.event.set()
        self._reserved_rule_names.clear()
        for entry in entries:
            info = PendingInfo(
                token=entry.token,
                peer=entry.peer,
                connection=clone(entry.connection),
                created=entry.created,
                group_key=entry.group_key,
            )
            self._emit(
                "pending_removed",
                {"token": entry.token, "reason": "shutdown", "entry": info, "missed": False},
            )


# ---------------------------------------------------------------------------
# Server lifecycle wrapper
# ---------------------------------------------------------------------------


class GatekeeperServer:
    """Owns the socket lock, socket permissions and the gRPC server."""

    def __init__(
        self,
        socket_uri: str = DEFAULT_SOCKET_URI,
        event_sink: Callable[[str, object], None] | None = None,
        max_workers: int = DEFAULT_GRPC_WORKERS,
    ):
        self.socket_uri = socket_uri
        self.socket_path = socket_path_from_uri(socket_uri)
        self.max_workers = max_workers
        self.service = GatekeeperService(event_sink=event_sink)
        self._server: Optional[grpc.Server] = None
        self._instance_lock: Optional[InstanceLock] = None
        self._socket_identity: tuple[int, int] | None = None
        self._started = False

    def start(self) -> "GatekeeperServer":
        if self._started:
            return self
        if getattr(self.service, "_shutting_down", False):
            # A stopped service is one-shot (AskRule/notifications refuse to
            # run); recreate it so a restarted server is fully usable.
            self.service = GatekeeperService(
                event_sink=getattr(self.service, "_event_sink", None)
            )
        lock = InstanceLock(self.socket_path).acquire()
        try:
            prepare_socket_path(self.socket_path)
            parent = os.path.dirname(self.socket_path) or "/"
            if not os.path.isdir(parent):
                raise SocketSetupError(f"Socket directory does not exist: {parent}")
            old_umask = os.umask(0o027)
            server = None
            try:
                server = grpc.server(
                    futures.ThreadPoolExecutor(
                        max_workers=self.max_workers,
                        thread_name_prefix="gatekeeper-grpc",
                    ),
                    options=(
                        ("grpc.keepalive_time_ms", 5000),
                        ("grpc.keepalive_timeout_ms", 20000),
                        ("grpc.keepalive_permit_without_calls", True),
                        ("grpc.max_send_message_length", MAX_GRPC_MESSAGE_BYTES),
                        ("grpc.max_receive_message_length", MAX_GRPC_MESSAGE_BYTES),
                    ),
                )
                ui_pb2_grpc.add_UIServicer_to_server(self.service, server)
                bind_target = socket_uri_from_path(self.socket_path)
                bound = server.add_insecure_port(bind_target)
                if not bound:
                    raise SocketSetupError(f"Failed to bind {self.socket_path}")
                # Tighten permissions before the socket starts accepting
                # connections (umask already restricts creation to 0640/0700).
                os.chmod(self.socket_path, 0o640)
                server.start()
            except Exception:
                if server is not None:
                    try:
                        server.stop(0)
                    except Exception:
                        pass
                raise
            finally:
                os.umask(old_umask)
            try:
                os.chmod(self.socket_path, 0o640)
                st = os.lstat(self.socket_path)
                if not stat.S_ISSOCK(st.st_mode):
                    raise SocketSetupError(f"{self.socket_path} is not a socket after binding")
                if st.st_uid != os.getuid():
                    raise SocketSetupError(
                        f"Socket {self.socket_path} is owned by uid {st.st_uid}, expected {os.getuid()}"
                    )
                if stat.S_IMODE(st.st_mode) != 0o640:
                    raise SocketSetupError(
                        f"Socket mode is {oct(stat.S_IMODE(st.st_mode))}, expected 0o640"
                    )
                self._socket_identity = (st.st_dev, st.st_ino)
            except Exception:
                try:
                    server.stop(0)
                except Exception:
                    pass
                raise
            self._server = server
            self._instance_lock = lock
            self._started = True
            return self
        except Exception:
            lock.release()
            raise

    def stop(self, grace: float = 0) -> None:
        if not self._started:
            return
        self._started = False
        self.service.shutdown()
        server = self._server
        self._server = None
        if server is not None:
            try:
                server.stop(grace)
            except Exception:
                pass
        # Remove the socket only if it is still the exact socket we created.
        if self._socket_identity is not None:
            try:
                st = os.lstat(self.socket_path)
                if (
                    stat.S_ISSOCK(st.st_mode)
                    and (st.st_dev, st.st_ino) == self._socket_identity
                    and st.st_uid == os.getuid()
                ):
                    os.unlink(self.socket_path)
            except OSError:
                pass
            self._socket_identity = None
        if self._instance_lock is not None:
            self._instance_lock.release()
            self._instance_lock = None

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.stop()
        return False


def make_rule_for_connection(connection, action, duration, scope=SCOPE_APP, existing_names=()):
    return build_rule(connection, action, duration, scope=scope, existing_names=existing_names)


def rule_to_text(rule) -> str:
    return rule_sentence(rule)
