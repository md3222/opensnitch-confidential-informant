"""gRPC UI service implementing the five OpenSnitch UIServicer RPCs.

Design rules from PLAN.md:
  * Never reuse stock ``UIService``/``PromptDialog`` (silent DefaultAction
    rewrite, countdown auto-decision).
  * ``Subscribe`` passes the daemon's ClientConfig through unchanged.
  * ``AskRule`` waits on a ``threading.Event`` until an explicit user
    decision; context cancellation removes the prompt and returns ``None``.
    Gatekeeper never decides on a timer, but opensnitchd puts its own deadline
    on every AskRule call (120 s in 1.6.9) and then applies its configured
    DefaultAction.  That deadline is recorded so the UI can show it.
  * Rule changes are sent as Notifications and only reflected in local state
    after a matching NotificationReply with code OK arrives.
  * Unix socket is user-owned, mode 0640, with stale-socket verification and
    a single-instance lock.
"""

from __future__ import annotations

import asyncio
import errno
import fcntl
import hashlib
import json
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

from .appident import app_identity_key
from .proto_bridge import (
    ACTIONS,
    DURATION_ONCE,
    UI_DURATIONS,
    clone,
    is_valid_go_duration,
    ui_pb2,
    ui_pb2_grpc,
)
from .rules import (
    SCOPE_APP,
    SCOPES,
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
    # Wall-clock time at which opensnitchd stops waiting (None if unknown).
    deadline: float | None = None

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
    # True when opensnitchd's own deadline passed before the user answered.
    expired: bool = False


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
    async_event: object | None = None
    loop: object | None = None
    missed_recorded: bool = False
    context_done: bool = False
    reserved_name: str = ""
    reservation_released: bool = False
    deadline: float | None = None


def _context_deadline(context, now: float) -> float | None:
    """Return the caller's RPC deadline as wall-clock time, if it set one."""
    try:
        remaining = context.time_remaining()
        if remaining is None:
            return None
        remaining = float(remaining)
    except Exception:
        return None
    # gRPC reports an absurdly large value when no deadline was set.
    if not 0.0 <= remaining <= 86400.0:
        return None
    return now + remaining


def _deadline_passed(deadline: float | None, now: float) -> bool:
    """Whether a cancellation at *now* was caused by the RPC deadline."""
    return deadline is not None and now >= deadline - 1.0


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
    async_loop: object | None = None
    async_notify_event: object | None = None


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
    if "\x00" in path:
        raise SocketSetupError("Unix socket path must not contain NUL bytes")
    try:
        encoded_len = len(os.fsencode(path))
    except Exception as exc:
        raise SocketSetupError(f"Invalid unix socket path: {uri!r}") from exc
    # Linux sockaddr_un.sun_path is 108 bytes including the terminating NUL.
    if encoded_len > 107:
        raise SocketSetupError(
            "Unix socket path is too long (maximum 107 bytes): "
            f"{len(os.fsencode(path))} bytes"
        )
    return path


def socket_uri_from_path(path: str) -> str:
    return "unix://" + path


def _lock_path_for_socket(path: str) -> str:
    base = os.environ.get("XDG_RUNTIME_DIR")
    if not base or not os.path.isdir(base):
        base = os.path.join(os.path.expanduser("~"), ".cache", "gatekeeper")
    else:
        base = os.path.join(base, "gatekeeper")
    try:
        canonical = os.path.realpath(os.path.abspath(path))
    except Exception:
        canonical = path
    digest = hashlib.sha256(canonical.encode("utf-8", "replace")).hexdigest()[:16]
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
        self._reserved_rule_names: set[tuple[str, str]] = set()
        self._reserved_rule_counts: dict[tuple[str, str], int] = {}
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

    @staticmethod
    def _signal_node_notify(node: _NodeState) -> None:
        event = getattr(node, "async_notify_event", None)
        loop = getattr(node, "async_loop", None)
        if event is not None and loop is not None:
            try:
                loop.call_soon_threadsafe(event.set)
            except Exception:
                pass

    @staticmethod
    def _wake_entry(entry: _PendingEntry) -> None:
        """Wake either the sync AskRule waiter or an aio await without threads."""
        try:
            entry.event.set()
        except Exception:
            pass
        async_event = getattr(entry, "async_event", None)
        loop = getattr(entry, "loop", None)
        if async_event is not None and loop is not None:
            try:
                loop.call_soon_threadsafe(async_event.set)
            except Exception:
                pass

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

    def default_action(self) -> str:
        """The daemon's configured DefaultAction ("allow"/"deny"/"reject").

        opensnitchd applies it to requests nobody answered in time.  Read-only:
        Gatekeeper reports this value and never changes it.  "" if unknown.
        """
        try:
            config = json.loads(self.primary_status().get("config") or "{}")
            action = str(config.get("DefaultAction", "") or "").strip().lower()
        except (AttributeError, TypeError, ValueError):
            return ""
        return action if action in ("allow", "deny", "reject") else ""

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

    def get_rules(self, peer: str | None = None) -> list | None:
        with self._lock:
            if peer is not None:
                # Explicit peer reads fail closed: an absent, offline or
                # not-yet-subscribed node must not look like a valid empty
                # rule list (auto policy would treat that as "no Block rules").
                try:
                    node = self._nodes.get(peer)
                except TypeError:
                    node = None
                if node is None or not node.online or not node.subscribed:
                    return None
                return [clone(r) for r in node.rules]
            p = self._select_peer_locked(None)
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
                    expired=m.expired,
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
            deadline=entry.deadline,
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
            has_stats = bool(
                hasattr(request, "HasField") and request.HasField("stats")
            )
            if has_stats:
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
                # If the sender's wait already timed out and removed its
                # waiter, do not deliver a stale queued rule mutation later.
                try:
                    item_id = int(getattr(item, "id", 0) or 0)
                except Exception:
                    item_id = 0
                if item_id:
                    with self._lock:
                        if (
                            node.stream_id != stream_id
                            or item_id not in node.pending_replies
                        ):
                            continue
                yield item
        finally:
            close_event.set()
            self._finish_stream(node, stream_id)

    def _ask_context_active(self, entry, context) -> bool:
        if entry is not None and getattr(entry, "context_done", False):
            return False
        return self._context_active(context)

    def _context_active(self, context) -> bool:
        try:
            is_active = getattr(context, "is_active", None)
            if callable(is_active):
                return bool(is_active())
            cancelled = getattr(context, "cancelled", None)
            if callable(cancelled):
                return not bool(cancelled())
            done = getattr(context, "done", None)
            if callable(done):
                return not bool(done())
        except Exception:
            pass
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
            self._signal_node_notify(node)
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

    def _reserve_rule_name_locked(
        self, peer: str, name: str, count: int = 1
    ) -> None:
        name = str(name or "")
        if not name or count <= 0:
            return
        key = (str(peer or ""), name)
        self._reserved_rule_counts[key] = (
            self._reserved_rule_counts.get(key, 0) + int(count)
        )
        self._reserved_rule_names.add(key)

    def _release_rule_name_locked(
        self, peer: str, name: str, count: int = 1
    ) -> None:
        name = str(name or "")
        if not name:
            return
        key = (str(peer or ""), name)
        remaining = self._reserved_rule_counts.get(key, 0) - int(count)
        if remaining > 0:
            self._reserved_rule_counts[key] = remaining
        else:
            self._reserved_rule_counts.pop(key, None)
            self._reserved_rule_names.discard(key)

    def _release_entry_reservation_locked(self, entry) -> None:
        if entry is None or getattr(entry, "reservation_released", False):
            return
        entry.reservation_released = True
        name = str(getattr(entry, "reserved_name", "") or "")
        if not name and getattr(entry, "decision", None) is not None:
            name = str(getattr(entry.decision, "name", "") or "")
        if name:
            peer = str(getattr(entry, "peer", "") or "")
            self._release_rule_name_locked(peer, name)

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
        duration_ok = rule.duration in UI_DURATIONS
        if not duration_ok and allow_timed:
            duration_ok = is_valid_go_duration(rule.duration)
        if not duration_ok:
            return OperationResult(False, f"Unsupported duration: {rule.duration!r}")
        payload = clone(rule)
        notif = ui_pb2.Notification(type=ui_pb2.CHANGE_RULE, rules=[payload])
        with self._lock:
            target = self._select_peer_locked(peer)
        if target is None:
            return OperationResult(False, "Protection engine is not connected")
        with self._rule_lock_for(target, payload.name):
            with self._lock:
                if (target, payload.name) in self._reserved_rule_names:
                    return OperationResult(
                        False,
                        f"Permission name {payload.name!r} is reserved by a pending decision",
                    )
                self._reserve_rule_name_locked(target, payload.name)
            reserved = True
            try:
                res = self.send_notification(notif, peer=target)
                if not res.ok:
                    return res
                with self._lock:
                    self._update_rule_cache_locked(target, payload)
                    payload_info = self._rules_payload_locked(target)
                    self._release_rule_name_locked(target, payload.name)
                    reserved = False
                self._emit("rules_changed", payload_info)
                return OperationResult(True, rule=clone(payload))
            finally:
                if reserved:
                    with self._lock:
                        self._release_rule_name_locked(target, payload.name)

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
        try:
            raw_args = getattr(connection, "process_args", []) or []
            args = [
                a.decode("utf-8", "replace") if isinstance(a, bytes) else str(a)
                for a in raw_args
                if a is not None and a != b"" and a != ""
            ]
        except Exception:
            args = []
        if path:
            # Distinguish different scripts/inline code hosted by the same
            # interpreter (bash/python/node/java) while keeping ordinary apps
            # keyed by path exactly as before.
            try:
                return app_identity_key(path, args) or path
            except Exception:
                return path
        if args:
            return " ".join(args)
        # ui_pb2.Connection has no process_command field; derive it from args
        # if a caller supplied an object with that attribute (e.g. tests).
        cmd = str(getattr(connection, "process_command", "") or "").strip()
        if cmd:
            return cmd
        pid = int(getattr(connection, "process_id", 0) or 0)
        if pid:
            return f"pid:{pid}"
        return ""

    def _ask_register(self, request, context, async_event=None, loop=None):
        peer = self._peer_of(context)
        created = time.time()
        deadline = _context_deadline(context, created)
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
                async_event=async_event,
                loop=loop,
                deadline=deadline,
            )
            self._pending[token] = entry
            info = self._pending_info(entry)
            node = self._nodes.get(peer)
            if node is not None:
                node.last_seen = created
        self._emit("pending_added", info)
        return token, entry, peer, connection, group_key

    def _cancel_pending_ask(self, token: int) -> None:
        """Remove a still-pending AskRule request and record it as missed.

        Never manufactures a decision; safe to call more than once.
        """
        removed_info = None
        missed_payload = None
        with self._lock:
            cur = self._pending.pop(token, None)
            if cur is not None:
                cur.cancelled = True
                cur.missed_recorded = True
                self._wake_entry(cur)
                now = time.time()
                missed = MissedInfo(
                    token=cur.token,
                    peer=cur.peer,
                    connection=clone(cur.connection),
                    missed_at=now,
                    reason="cancelled",
                    group_key=cur.group_key,
                    expired=_deadline_passed(cur.deadline, now),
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

    def _record_missed_cancelled(
        self, entry, token, peer, connection, group_key, rule_name: str = ""
    ) -> None:
        """Record a decided-but-undelivered AskRule and release its name once."""
        now = time.time()
        with self._lock:
            if entry is not None:
                if entry.missed_recorded:
                    return
                entry.missed_recorded = True
                had_reservation = bool(
                    entry.reserved_name
                    or (
                        entry.decision is not None
                        and getattr(entry.decision, "name", "")
                    )
                )
                self._release_entry_reservation_locked(entry)
                if rule_name and not had_reservation:
                    self._release_rule_name_locked(
                        str(getattr(entry, "peer", "") or peer or ""), rule_name
                    )
            elif rule_name:
                self._release_rule_name_locked(peer, rule_name)
            self._missed.append(
                MissedInfo(
                    token=token,
                    peer=peer,
                    connection=clone(connection),
                    missed_at=now,
                    reason="cancelled",
                    group_key=group_key,
                    expired=_deadline_passed(
                        getattr(entry, "deadline", None), now
                    ),
                )
            )
            if len(self._missed) > 50:
                self._missed = self._missed[-50:]
            missed_payload = [clone(m.connection) for m in self._missed]
        self._emit("missed_changed", missed_payload)

    def _abort_pending_ask(
        self, entry, token, peer, connection, group_key
    ) -> None:
        """Cancel an AskRule that cannot wait, including race-decided entries.

        If resolve_pending already popped the entry and attached a decision
        just before the RPC was cancelled, ``_cancel_pending_ask`` has nothing
        left to remove.  Record the missed request and release the reserved
        name exactly once, matching the async cancellation path.
        """
        with self._lock:
            entry.context_done = True
        self._cancel_pending_ask(token)
        if entry.decision is not None and not entry.cancelled:
            self._record_missed_cancelled(
                entry,
                token,
                peer,
                connection,
                group_key,
                str(getattr(entry.decision, "name", "") or ""),
            )

    def _ask_finalize(self, entry, token, peer, connection, group_key, context):
        with self._lock:
            decided = entry.decision is not None and not entry.cancelled
            rule = clone(entry.decision) if decided else None
        if rule is None:
            with self._lock:
                self._release_entry_reservation_locked(entry)
            return None
        if not self._ask_context_active(entry, context):
            # Decision was made but the daemon cancelled the RPC before we
            # could return it.  Do not persist/update UI; record as missed.
            self._record_missed_cancelled(
                entry, token, peer, connection, group_key, rule.name
            )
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
            # one-shot rules the name was never persisted.  Release this
            # entry's reservation (shared once rules use a per-entry count).
            self._release_entry_reservation_locked(entry)
        # Confirm only after the RPC was verified active; the UI uses this to
        # show the success toast/undo instead of assuming the daemon applied it.
        self._emit(
            "pending_confirmed",
            {"peer": peer, "token": token, "rule": clone(rule)},
        )
        return rule

    def AskRule(self, request, context):
        registered = self._ask_register(request, context)
        if registered is None:
            return None
        token, entry, peer, connection, group_key = registered

        def on_context_done(*_args):
            with self._lock:
                entry.context_done = True
            self._cancel_pending_ask(token)

        callback_registered = False
        try:
            add_callback = getattr(context, "add_callback", None)
            if callable(add_callback):
                callback_registered = bool(add_callback(on_context_done))
        except Exception:
            callback_registered = False
        try:
            add_done_callback = getattr(context, "add_done_callback", None)
            if callable(add_done_callback):
                add_done_callback(on_context_done)
                callback_registered = True
        except Exception:
            pass
        if not callback_registered or not self._ask_context_active(entry, context):
            # The RPC was already cancelled before/while registering the
            # callback; clean up immediately rather than waiting forever.
            self._abort_pending_ask(
                entry, token, peer, connection, group_key
            )
            return None

        # Gatekeeper itself never decides on a timer.  The wait ends with an
        # explicit decision or when opensnitchd cancels the call (its own
        # deadline), which wakes this event through on_context_done.
        entry.event.wait()
        return self._ask_finalize(
            entry, token, peer, connection, group_key, context
        )

    def resolve_pending(
        self,
        tokens: Iterable[int],
        action: str,
        duration: str,
        scope: str = SCOPE_APP,
        ignore_stale: bool = False,
    ) -> OperationResult:
        """Resolve one pending group with an explicit user decision.

        Returns the rule that will be returned to the daemon for the pending
        RPCs.  No notification is sent: AskRule itself carries the rule back.
        With ``ignore_stale=True`` tokens that were cancelled/moved between
        reading and resolving are skipped instead of failing the whole batch.
        """
        if isinstance(tokens, (str, bytes, bytearray)):
            return OperationResult(False, "Invalid pending token")
        try:
            token_list = sorted({int(t) for t in tokens})
        except (TypeError, ValueError, OverflowError):
            return OperationResult(False, "Invalid pending token")
        with self._lock:
            if self._shutting_down:
                return OperationResult(False, "Gatekeeper is shutting down")
            if ignore_stale:
                token_list = [t for t in token_list if t in self._pending]
                if not token_list:
                    result = OperationResult(True, rule=None)
                    result.resolved_tokens = 0
                    result.resolved_token_ids = []
                    result.resolved_groups = 0
                    result.rules = []
                    return result
            elif not token_list or any(t not in self._pending for t in token_list):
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
            # Include names already promised to in-flight decisions for this
            # peer only: AskRule threads update the rule cache only after
            # their RPC returns, so two quick decisions for the same app would
            # otherwise generate the same rule name, while unrelated peers
            # must not block or suffix each other's names.
            reserved_here = {
                name for (reserved_peer, name) in self._reserved_rule_names
                if reserved_peer == peer
            }
            existing_names = sorted(set(existing_names) | reserved_here)
            ordered_entries = sorted(entries, key=lambda e: (e.created, e.token))
            assigned: list[tuple[_PendingEntry, object]] = []
            unique_rules: list = []
            name_counts: dict[str, int] = {}
            try:
                rule = build_rule(
                    first.connection,
                    action,
                    duration,
                    scope=scope,
                    existing_names=existing_names,
                )
                if duration == DURATION_ONCE:
                    # One-time rules are not persisted by the daemon, so every
                    # entry in the group may share the same response rule.
                    for entry in ordered_entries:
                        assigned.append((entry, clone(rule)))
                    name_counts[rule.name] = name_counts.get(rule.name, 0) + len(
                        ordered_entries
                    )
                    unique_rules.append(clone(rule))
                else:
                    # Daemon rules.Add() runs for every AskRule result and
                    # setUniqueName() renames duplicates, which would persist
                    # hidden duplicate rules.  Give only the first entry the
                    # persistent rule; every other entry gets a distinct
                    # one-time rule with the same action/scope.
                    all_names = list(existing_names) + [rule.name]
                    assigned.append((ordered_entries[0], clone(rule)))
                    name_counts[rule.name] = 1
                    unique_rules.append(clone(rule))
                    for entry in ordered_entries[1:]:
                        once_rule = build_rule(
                            entry.connection,
                            action,
                            DURATION_ONCE,
                            scope=scope,
                            existing_names=all_names,
                        )
                        all_names.append(once_rule.name)
                        assigned.append((entry, clone(once_rule)))
                        name_counts[once_rule.name] = (
                            name_counts.get(once_rule.name, 0) + 1
                        )
                        unique_rules.append(clone(once_rule))
            except ValueError as exc:
                return OperationResult(False, str(exc))
            except Exception as exc:
                LOG.exception("resolve_pending failed while building rules")
                return OperationResult(False, str(exc))
            for name, count in name_counts.items():
                self._reserve_rule_name_locked(peer, name, count)
            removed = []
            for entry, entry_rule in assigned:
                self._pending.pop(entry.token, None)
                entry.decision = clone(entry_rule)
                entry.reserved_name = entry_rule.name
                entry.resolved = True
                self._wake_entry(entry)
                removed.append(self._pending_info(entry))
        for info in removed:
            self._emit(
                "pending_removed",
                {"token": info.token, "reason": "decided", "entry": info, "missed": False},
            )
        result = OperationResult(
            True, rule=clone(assigned[0][1]) if assigned else None
        )
        result.resolved_tokens = len(removed)
        result.resolved_token_ids = sorted({info.token for info in removed})
        result.resolved_groups = 1
        result.rules = unique_rules
        return result

    def resolve_pending_groups(
        self,
        token_groups: Iterable[Iterable[int]],
        action: str,
        duration: str,
        scope: str = SCOPE_APP,
        ignore_stale: bool = False,
    ) -> OperationResult:
        """Resolve several pending groups atomically with de-duplicated rules.

        The inspector can match more than one pending group for one live row
        (for example the same request once with a DNS hostname and once with
        the literal IP).  Building one rule per group produced duplicate
        permissions, so equivalent rules are shared and delivered to every
        group's AskRule RPC.  If any group cannot build the requested scope
        (for example host scope for a group without a hostname), nothing is
        resolved and the error is returned so the caller can choose a valid
        scope.
        """
        if action not in ACTIONS:
            return OperationResult(False, f"Unsupported action: {action!r}")
        if duration not in UI_DURATIONS:
            return OperationResult(False, f"Unsupported duration: {duration!r}")
        if scope not in SCOPES:
            return OperationResult(False, f"Unsupported scope: {scope!r}")
        if isinstance(token_groups, (str, bytes, bytearray)):
            return OperationResult(False, "Invalid pending group list")
        try:
            raw_groups = []
            for group in token_groups:
                if isinstance(group, (str, bytes, bytearray)):
                    return OperationResult(False, "Invalid pending token")
                raw_groups.append(list(group))
        except (TypeError, ValueError, OverflowError):
            return OperationResult(False, "Invalid pending group list")

        removed = []
        with self._lock:
            if self._shutting_down:
                return OperationResult(False, "Gatekeeper is shutting down")
            group_entries_list = []
            seen_tokens: set[int] = set()
            seen_group_keys: set = set()
            for raw_tokens in raw_groups:
                try:
                    token_list = sorted({int(t) for t in raw_tokens})
                except (TypeError, ValueError, OverflowError):
                    return OperationResult(False, "Invalid pending token")
                if not token_list:
                    if ignore_stale:
                        continue
                    return OperationResult(False, "No pending requests selected")
                if ignore_stale:
                    token_list = [t for t in token_list if t in self._pending]
                    if not token_list:
                        continue
                elif any(t not in self._pending for t in token_list):
                    return OperationResult(False, "That request is no longer waiting")
                for token in token_list:
                    if token in seen_tokens:
                        return OperationResult(False, "Duplicate pending token")
                    seen_tokens.add(token)
                entries = [self._pending[t] for t in token_list]
                group_keys = {entry.group_key for entry in entries}
                if len(group_keys) != 1:
                    return OperationResult(
                        False,
                        "Those tokens belong to different pending groups; decide them separately",
                    )
                group_key = next(iter(group_keys))
                if group_key in seen_group_keys:
                    return OperationResult(False, "Duplicate pending group")
                seen_group_keys.add(group_key)
                group_entries_list.append((token_list, entries))
            if not group_entries_list:
                result = OperationResult(True, rule=None)
                result.resolved_tokens = 0
                result.resolved_token_ids = []
                result.resolved_groups = 0
                result.rules = []
                return result
            all_entries = [
                entry
                for _tokens, entries in group_entries_list
                for entry in entries
            ]
            peers = {entry.peer for entry in all_entries}
            if len(peers) != 1:
                return OperationResult(
                    False,
                    "Those requests belong to different protection engines; decide them separately",
                )
            peer = next(iter(peers))
            node = self._nodes.get(peer)
            all_names = [r.name for r in node.rules] if node else []
            reserved_here = {
                name for (reserved_peer, name) in self._reserved_rule_names
                if reserved_peer == peer
            }
            all_names = sorted(set(all_names) | reserved_here)
            built_by_sig = {}
            assignments: list[tuple[_PendingEntry, object]] = []
            unique_rules: list = []
            seen_unique_names: set[str] = set()
            name_counts: dict[str, int] = {}

            def add_rule(entry, rule):
                assignments.append((entry, rule))
                name_counts[rule.name] = name_counts.get(rule.name, 0) + 1
                if rule.name not in seen_unique_names:
                    seen_unique_names.add(rule.name)
                    unique_rules.append(clone(rule))

            def add_once_rule(entry):
                once_rule = build_rule(
                    entry.connection,
                    action,
                    DURATION_ONCE,
                    scope=scope,
                    existing_names=all_names,
                )
                all_names.append(once_rule.name)
                add_rule(entry, clone(once_rule))
                return once_rule

            resolved_groups = 0
            try:
                for _token_list, entries in group_entries_list:
                    ordered_entries = sorted(
                        entries, key=lambda e: (e.created, e.token)
                    )
                    first = ordered_entries[0]
                    rule = build_rule(
                        first.connection,
                        action,
                        duration,
                        scope=scope,
                        existing_names=all_names,
                    )
                    sig = (
                        rule.action,
                        rule.duration,
                        scope,
                        rule.operator.SerializeToString(),
                    )
                    shared = built_by_sig.get(sig)
                    if shared is None:
                        built_by_sig[sig] = rule
                        all_names.append(rule.name)
                        if duration == DURATION_ONCE:
                            for entry in ordered_entries:
                                add_rule(entry, clone(rule))
                        else:
                            # Only one delivered entry per unique rule gets
                            # the persistent rule; every other entry gets a
                            # distinct one-time rule so the daemon never
                            # persists hidden renamed duplicates.
                            add_rule(ordered_entries[0], clone(rule))
                            for entry in ordered_entries[1:]:
                                add_once_rule(entry)
                    elif duration == DURATION_ONCE:
                        # Shared one-time rule: daemon does not persist it, so
                        # equivalent groups may reuse the same response rule.
                        for entry in ordered_entries:
                            add_rule(entry, clone(shared))
                    else:
                        for entry in ordered_entries:
                            add_once_rule(entry)
                    resolved_groups += 1
            except ValueError as exc:
                return OperationResult(False, str(exc))
            except Exception as exc:
                LOG.exception("resolve_pending_groups failed while building rules")
                return OperationResult(False, str(exc))
            for name, count in name_counts.items():
                self._reserve_rule_name_locked(peer, name, count)
            for entry, entry_rule in assignments:
                self._pending.pop(entry.token, None)
                entry.decision = clone(entry_rule)
                entry.reserved_name = entry_rule.name
                entry.resolved = True
                self._wake_entry(entry)
                removed.append(self._pending_info(entry))
        for info in removed:
            self._emit(
                "pending_removed",
                {"token": info.token, "reason": "decided", "entry": info, "missed": False},
            )
        result = OperationResult(
            True, rule=clone(assignments[0][1]) if assignments else None
        )
        result.resolved_tokens = len(removed)
        result.resolved_token_ids = sorted({info.token for info in removed})
        result.resolved_groups = resolved_groups
        result.rules = unique_rules
        return result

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
                self._wake_entry(entry)
            for node in self._nodes.values():
                waiters.extend(node.pending_replies.values())
                node.pending_replies.clear()
                close_event = node.stream_close_event
                if close_event is not None:
                    close_event.set()
                node.notify_queue.put(None)
                self._signal_node_notify(node)
                nodes.append(node)
        for waiter in waiters:
            waiter.error = "Gatekeeper is shutting down"
            waiter.event.set()
        self._reserved_rule_names.clear()
        self._reserved_rule_counts.clear()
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


class AsyncGatekeeperService(GatekeeperService):
    """grpc.aio adapters over the synchronous GatekeeperService core.

    Ping/Subscribe/PostAlert stay quick synchronous state updates.  AskRule
    awaits an asyncio.Event instead of blocking a gRPC worker thread, and the
    Notifications stream awaits asynchronously, so a burst of paused prompts
    can never starve Ping/Subscribe/Notifications/new prompts.
    """

    async def Ping(self, request, context):
        return GatekeeperService.Ping(self, request, context)

    async def Subscribe(self, node_config, context):
        return GatekeeperService.Subscribe(self, node_config, context)

    async def PostAlert(self, alert, context):
        return GatekeeperService.PostAlert(self, alert, context)

    async def AskRule(self, request, context):
        loop = asyncio.get_running_loop()
        async_event = asyncio.Event()
        # Attach the async waiter before the entry becomes visible to
        # resolve_pending/cancel callers, otherwise an immediate decision
        # could set entry.event before async_event exists and this coroutine
        # would wait forever.
        registered = self._ask_register(
            request, context, async_event=async_event, loop=loop
        )
        if registered is None:
            return None
        token, entry, peer, connection, group_key = registered

        def on_done(_ctx=None):
            # Covers cancellation paths that do not cancel this coroutine.
            with self._lock:
                entry.context_done = True
            self._cancel_pending_ask(token)

        try:
            context.add_done_callback(on_done)
        except Exception:
            pass
        if not self._ask_context_active(entry, context):
            self._abort_pending_ask(
                entry, token, peer, connection, group_key
            )
            return None
        try:
            await async_event.wait()
        except asyncio.CancelledError:
            # resolve_pending may have popped the entry and set a decision
            # just before cancellation arrived; _ask_finalize will not run in
            # that case, so release the reserved name and record the missed
            # request here.
            self._abort_pending_ask(
                entry, token, peer, connection, group_key
            )
            raise
        return self._ask_finalize(
            entry, token, peer, connection, group_key, context
        )

    async def Notifications(self, request_iterator, context):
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
            old_loop = getattr(node, "async_loop", None)
            old_async_event = getattr(node, "async_notify_event", None)
            node.pending_replies.clear()
            node.stream_id = stream_id
            close_event = threading.Event()
            node.stream_close_event = close_event
            my_queue: "queue.Queue" = queue.Queue()
            node.notify_queue = my_queue
            notify_event = asyncio.Event()
            node.async_loop = asyncio.get_running_loop()
            node.async_notify_event = notify_event
            node.online = True
            node.last_seen = time.time()
            summary = self._node_summary(node)
        if old_close is not None:
            old_close.set()
        if old_loop is not None and old_async_event is not None:
            try:
                old_loop.call_soon_threadsafe(old_async_event.set)
            except Exception:
                pass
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

        async def read_replies():
            try:
                async for reply in request_iterator:
                    if reply is None:
                        continue
                    if close_event.is_set():
                        break
                    with self._lock:
                        if node.stream_id != stream_id:
                            break
                        try:
                            reply_id = int(reply.id)
                        except Exception:
                            continue
                        waiter = node.pending_replies.pop(reply_id, None)
                        if waiter is not None:
                            waiter.reply = clone(reply)
                            waiter.event.set()
            except asyncio.CancelledError:
                pass
            except Exception as exc:
                if not isinstance(exc, grpc.RpcError):
                    LOG.exception("notification reply reader failed")
            finally:
                close_event.set()
                try:
                    my_queue.put(None)
                except Exception:
                    pass
                try:
                    notify_event.set()
                except Exception:
                    pass
                self._finish_stream(node, stream_id)

        reader_task = asyncio.create_task(read_replies())

        def on_done(_ctx=None):
            close_event.set()
            try:
                my_queue.put(None)
            except Exception:
                pass
            try:
                notify_event.set()
            except Exception:
                pass
            self._finish_stream(node, stream_id)

        try:
            context.add_done_callback(on_done)
        except Exception:
            pass

        try:
            while not close_event.is_set():
                try:
                    item = my_queue.get_nowait()
                except queue.Empty:
                    notify_event.clear()
                    if not my_queue.empty():
                        continue
                    if not self._context_active(context):
                        break
                    await notify_event.wait()
                    continue
                if close_event.is_set():
                    break
                if item is None:
                    if close_event.is_set():
                        break
                    continue
                try:
                    item_id = int(getattr(item, "id", 0) or 0)
                except Exception:
                    item_id = 0
                if item_id:
                    with self._lock:
                        if (
                            node.stream_id != stream_id
                            or item_id not in node.pending_replies
                        ):
                            continue
                yield item
        except asyncio.CancelledError:
            raise
        finally:
            close_event.set()
            try:
                my_queue.put(None)
            except Exception:
                pass
            self._finish_stream(node, stream_id)
            try:
                reader_task.cancel()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Server lifecycle wrapper
# ---------------------------------------------------------------------------


class GatekeeperServer:
    """Owns the socket lock, socket permissions and the grpc.aio server."""

    def __init__(
        self,
        socket_uri: str = DEFAULT_SOCKET_URI,
        event_sink: Callable[[str, object], None] | None = None,
        max_workers: int = DEFAULT_GRPC_WORKERS,
    ):
        self.socket_uri = socket_uri
        self.socket_path = socket_path_from_uri(socket_uri)
        self.max_workers = max_workers
        self.service = AsyncGatekeeperService(event_sink=event_sink)
        self._server = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread: threading.Thread | None = None
        self._loop_ready = threading.Event()
        self._instance_lock: Optional[InstanceLock] = None
        self._socket_identity: tuple[int, int] | None = None
        self._started = False

    def _loop_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        loop.call_soon(self._loop_ready.set)
        try:
            loop.run_forever()
        finally:
            try:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
            except Exception:
                pass
            try:
                loop.close()
            except Exception:
                pass

    def _ensure_loop(self) -> None:
        if self._loop is not None and self._loop_thread is not None and self._loop_thread.is_alive():
            return
        self._loop_ready = threading.Event()
        self._loop_thread = threading.Thread(
            target=self._loop_main,
            name="gatekeeper-grpc-loop",
            daemon=True,
        )
        self._loop_thread.start()
        if not self._loop_ready.wait(timeout=5.0):
            raise SocketSetupError("Timed out starting the Gatekeeper gRPC loop")

    def _stop_loop(self) -> None:
        loop = self._loop
        thread = self._loop_thread
        if loop is not None:
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)
        self._loop = None
        self._loop_thread = None

    async def _async_start(self, bind_target: str):
        server = grpc.aio.server(
            options=(
                ("grpc.keepalive_time_ms", 5000),
                ("grpc.keepalive_timeout_ms", 20000),
                ("grpc.keepalive_permit_without_calls", True),
                ("grpc.max_send_message_length", MAX_GRPC_MESSAGE_BYTES),
                ("grpc.max_receive_message_length", MAX_GRPC_MESSAGE_BYTES),
            ),
        )
        ui_pb2_grpc.add_UIServicer_to_server(self.service, server)
        old_umask = os.umask(0o027)
        try:
            bound = server.add_insecure_port(bind_target)
            if not bound:
                raise SocketSetupError(f"Failed to bind {self.socket_path}")
            # Tighten permissions before the socket starts accepting
            # connections (umask already restricts creation to 0640/0700).
            os.chmod(self.socket_path, 0o640)
            await server.start()
        except Exception:
            try:
                await server.stop(0)
            except Exception:
                pass
            raise
        finally:
            os.umask(old_umask)
        return server

    @staticmethod
    async def _async_stop(server, grace: float) -> None:
        try:
            await server.stop(grace)
        except Exception:
            pass

    def start(self) -> "GatekeeperServer":
        if self._started:
            return self
        if getattr(self.service, "_shutting_down", False):
            # A stopped service is one-shot (AskRule/notifications refuse to
            # run); recreate it so a restarted server is fully usable.
            self.service = AsyncGatekeeperService(
                event_sink=getattr(self.service, "_event_sink", None)
            )
        lock = InstanceLock(self.socket_path).acquire()
        try:
            prepare_socket_path(self.socket_path)
            parent = os.path.dirname(self.socket_path) or "/"
            if not os.path.isdir(parent):
                raise SocketSetupError(f"Socket directory does not exist: {parent}")
            self._ensure_loop()
            bind_target = socket_uri_from_path(self.socket_path)
            try:
                fut = asyncio.run_coroutine_threadsafe(
                    self._async_start(bind_target), self._loop
                )
                server = fut.result(timeout=15.0)
            except SocketSetupError:
                raise
            except RuntimeError as exc:
                raise SocketSetupError(str(exc)) from exc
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
                if self._loop is not None:
                    try:
                        asyncio.run_coroutine_threadsafe(
                            self._async_stop(server, 0), self._loop
                        ).result(timeout=5.0)
                    except Exception:
                        pass
                raise
            self._server = server
            self._instance_lock = lock
            self._started = True
            return self
        except Exception:
            self._stop_loop()
            lock.release()
            raise

    def stop(self, grace: float = 0) -> None:
        if not self._started:
            return
        self._started = False
        self.service.shutdown()
        server = self._server
        self._server = None
        loop = self._loop
        if server is not None and loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(
                    self._async_stop(server, grace), loop
                ).result(timeout=max(5.0, float(grace) + 3.0))
            except Exception:
                pass
        self._stop_loop()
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
