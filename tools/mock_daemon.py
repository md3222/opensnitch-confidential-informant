#!/usr/bin/env python3
"""Mock OpenSnitch daemon for Gatekeeper tests and manual GUI testing.

The real ``opensnitchd`` is the gRPC *client*: it subscribes to the UI server
on a unix socket, opens a bidirectional Notifications stream, sends Ping and
AskRule requests, and posts alerts.  This module implements both:

* A reusable :class:`MockDaemon` class for integration tests.
* A standalone CLI for exercising the Gatekeeper GUI/daemon server by hand.

Run directly with::

    PYTHONPATH=/path/to/gatekeeper python3 tools/mock_daemon.py \
        --socket unix:///tmp/gk-test.sock

The default socket is ``unix:///tmp/gk-test.sock`` so it never touches the
real OpenSnitch ``/tmp/osui.sock``.
"""

from __future__ import annotations

import argparse
import collections
import ipaddress
import json
import math
import os
import queue
import shlex
import sys
import threading
import time
import unicodedata
from typing import Callable, Optional, Sequence
from urllib.parse import unquote, urlsplit

# Allow running this file directly without setting PYTHONPATH.
if __package__ in (None, ""):
    _ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if _ROOT not in sys.path:
        sys.path.insert(0, _ROOT)

import grpc

from gatekeeper.proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    OPERAND_PROCESS_PATH,
    UI_DURATIONS,
    clone,
    serialize,
    ui_pb2,
    ui_pb2_grpc,
)

DEFAULT_SOCKET_URI = "unix:///tmp/gk-test.sock"
REAL_OSUI_SOCKET_PATH = "/tmp/osui.sock"

APP_PATHS = {
    "firefox": "/usr/lib/firefox/firefox",
    "firefox-esr": "/usr/lib/firefox-esr/firefox-esr",
    "chromium": "/usr/bin/chromium",
    "chromium-browser": "/usr/bin/chromium",
    "chrome": "/usr/bin/google-chrome",
    "google-chrome": "/usr/bin/google-chrome",
    "krunner": "/usr/bin/krunner",
    "curl": "/usr/bin/curl",
    "wget": "/usr/bin/wget",
    "python": "/usr/bin/python3",
    "python3": "/usr/bin/python3",
    "ssh": "/usr/bin/ssh",
    "sshd": "/usr/sbin/sshd",
    "kdeconnectd": "/usr/lib/x86_64-linux-gnu/libexec/kdeconnectd",
    "adb": "/usr/bin/adb",
}

HOST_IPS = {
    "example.com": "93.184.216.34",
    "www.example.com": "93.184.216.34",
    "example.org": "93.184.216.34",
    "example.net": "93.184.216.34",
    "google.com": "142.250.72.14",
    "www.google.com": "142.250.72.14",
    "github.com": "140.82.112.3",
    "api.github.com": "140.82.112.6",
    "cloudflare.com": "104.16.132.229",
    "dns.google": "8.8.8.8",
}

RULE_NOTIFICATION_TYPES = frozenset(
    {
        ui_pb2.CHANGE_RULE,
        ui_pb2.ENABLE_RULE,
        ui_pb2.DISABLE_RULE,
        ui_pb2.DELETE_RULE,
    }
)


class MockDaemonError(RuntimeError):
    pass


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def _make_simple_rule(
    name: str,
    action: str,
    duration: str,
    process_path: str,
    created: int,
    description: str,
) -> object:
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        precedence=False,
        nolog=False,
        action=action,
        duration=duration,
        created=created,
        description=description,
    )
    rule.operator.type = "simple"
    rule.operator.operand = OPERAND_PROCESS_PATH
    rule.operator.data = process_path
    return rule


def default_client_config() -> object:
    """Build a realistic default ClientConfig for the mock daemon."""
    cfg = ui_pb2.ClientConfig(
        id=1,
        name="opensnitchd",
        version="1.6.9",
        isFirewallRunning=True,
        config=json.dumps(
            {
                "DefaultAction": "deny",
                "DefaultDuration": "once",
                "InterceptUnknown": True,
                "ProcMonitorMethod": "ebpf",
                "Firewall": "nftables",
            },
            sort_keys=True,
        ),
        logLevel=0,
    )
    cfg.rules.add().CopyFrom(
        _make_simple_rule(
            "allow-firefox",
            ACTION_ALLOW,
            DURATION_ALWAYS,
            APP_PATHS["firefox"],
            1700000000,
            "Firefox can use the internet — Always",
        )
    )
    cfg.rules.add().CopyFrom(
        _make_simple_rule(
            "deny-krunner",
            ACTION_DENY,
            DURATION_ALWAYS,
            APP_PATHS["krunner"],
            1700000001,
            "KRunner is blocked from using the internet — Always",
        )
    )
    cfg.systemFirewall.Enabled = True
    cfg.systemFirewall.Version = 20240101
    return cfg


def make_connection(
    app: str = "firefox",
    host: str = "example.com",
    *,
    dst_ip: Optional[str] = None,
    dst_host: Optional[str] = None,
    dst_port: int = 443,
    protocol: str = "tcp",
    process_id: int = 4242,
    src_ip: str = "192.168.1.10",
    src_port: int = 51000,
    user_id: Optional[int] = None,
    args: Optional[Sequence[str]] = None,
) -> object:
    """Build a synthetic ui_pb2.Connection for AskRule tests/manual use.

    ``app`` may be a friendly app name (``firefox``, ``krunner``, ...) or a
    process path.  ``host`` may be a hostname or a literal IP address.
    """
    app_text = (app or "firefox").strip() or "firefox"
    if "/" in app_text or app_text.startswith("."):
        path = app_text
    else:
        path = APP_PATHS.get(app_text.lower(), f"/usr/bin/{app_text}")

    if dst_host is not None:
        host_name = dst_host
        ip = dst_ip or HOST_IPS.get(host_name.lower()) or "93.184.216.34"
    elif host and _is_ip(host):
        host_name = ""
        ip = dst_ip or host.strip()
    else:
        host_name = (host or "").strip()
        ip = dst_ip or HOST_IPS.get(host_name.lower()) or "93.184.216.34"

    process_args = list(args) if args is not None else [path]
    return ui_pb2.Connection(
        protocol=(protocol or "tcp").lower(),
        src_ip=src_ip,
        src_port=int(src_port),
        dst_ip=ip,
        dst_host=host_name,
        dst_port=int(dst_port),
        user_id=int(user_id if user_id is not None else os.getuid()),
        process_id=int(process_id),
        process_path=path,
        process_cwd="/home/user",
        process_args=process_args,
    )


def make_alert(
    text: str = "Mock alert from opensnitchd",
    *,
    alert_id: int = 42,
    connection=None,
) -> object:
    alert = ui_pb2.Alert(
        id=int(alert_id),
        text=text,
        type=ui_pb2.Alert.WARNING,
        action=ui_pb2.Alert.SHOW_ALERT,
        priority=ui_pb2.Alert.MEDIUM,
        what=ui_pb2.Alert.CONNECTION if connection is not None else ui_pb2.Alert.GENERIC,
    )
    alert.proc.pid = 4242
    alert.proc.path = APP_PATHS["firefox"]
    alert.proc.comm = "firefox"
    if connection is not None:
        alert.conn.CopyFrom(clone(connection))
    return alert


def notification_type_name(value: int) -> str:
    try:
        enum = ui_pb2.Notification.DESCRIPTOR.fields_by_name["type"].enum_type
        return enum.values_by_number[int(value)].name
    except Exception:
        return str(value)


def reply_code_name(value: int) -> str:
    try:
        enum = ui_pb2.NotificationReply.DESCRIPTOR.fields_by_name["code"].enum_type
        return enum.values_by_number[int(value)].name
    except Exception:
        return str(value)


def describe_rule(rule) -> str:
    return (
        f"{rule.name}: action={rule.action!r} duration={rule.duration!r} "
        f"enabled={bool(rule.enabled)} precedence={bool(rule.precedence)} "
        f"nolog={bool(rule.nolog)} created={int(rule.created)} "
        f"operator={rule.operator.type!r}/{rule.operator.operand!r}/"
        f"{rule.operator.data!r} children={len(rule.operator.list)} "
        f"description={rule.description!r}"
    )


def describe_notification(notification) -> str:
    parts = [
        f"id={int(notification.id)}",
        f"type={notification_type_name(notification.type)}({int(notification.type)})",
    ]
    if notification.data:
        parts.append(f"data={notification.data!r}")
    for rule in notification.rules:
        parts.append(f"rule[{describe_rule(rule)}]")
    return " ".join(parts)


def describe_rules(rules: dict) -> str:
    if not rules:
        return "(no rules)"
    return "\n".join(f"  {describe_rule(rule)}" for rule in rules.values())


class MockDaemon:
    """Reusable mock opensnitchd client for tests and manual tools."""

    def __init__(
        self,
        socket_uri: str = DEFAULT_SOCKET_URI,
        *,
        client_config=None,
        rules: Optional[Sequence[object]] = None,
        firewall_running: Optional[bool] = None,
        config_json: Optional[str] = None,
        name: Optional[str] = None,
        version: Optional[str] = None,
        system_firewall=None,
        timeout: float = 5.0,
        verbose: bool = False,
        log: Optional[Callable[[str], None]] = None,
    ):
        self.socket_uri = socket_uri
        self.timeout = float(timeout)
        self.verbose = bool(verbose)
        self._log = log or (lambda message: print(message, flush=True))

        if client_config is not None:
            cfg = clone(client_config)
        else:
            cfg = default_client_config()
        if name is not None:
            cfg.name = str(name)
        if version is not None:
            cfg.version = str(version)
        if firewall_running is not None:
            cfg.isFirewallRunning = bool(firewall_running)
        if config_json is not None:
            cfg.config = str(config_json)
        if rules is not None:
            cfg.ClearField("rules")
            for rule in rules:
                cfg.rules.add().CopyFrom(clone(rule))
        if system_firewall is not None:
            cfg.systemFirewall.CopyFrom(clone(system_firewall))

        self._base_config = clone(cfg)
        self.rules = {
            r.name: clone(r) for r in self._base_config.rules if getattr(r, "name", "")
        }

        self._cond = threading.Condition(threading.RLock())
        self.received_notifications: list = []
        self.reply_codes: collections.deque = collections.deque()
        self.auto_reply = True
        self._next_reply_error = False
        self._next_reply_error_data = "mock daemon error"
        self._notifications_by_id: dict[int, object] = {}

        self._channel = None
        self._stub = None
        self._channel_closed = True
        self._notifications_call = None
        self._reply_queue: Optional[queue.Queue] = None
        self._stream_stop: Optional[threading.Event] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._stream_open = False
        self._stream_started = False
        self._last_stream_error: Optional[BaseException] = None
        self._ask_futures: set = set()
        self._closing = False

        self.last_subscribed_request = None
        self.last_subscribe_reply = None
        self.subscribed_config = None

    # -- logging -----------------------------------------------------------

    def _print(self, message: str) -> None:
        if self.verbose:
            self._log(message)

    # -- config / rules ----------------------------------------------------

    def build_client_config(self):
        with self._cond:
            cfg = clone(self._base_config)
            cfg.ClearField("rules")
            for rule in self.rules.values():
                cfg.rules.add().CopyFrom(clone(rule))
            return cfg

    def rules_snapshot(self) -> dict:
        with self._cond:
            return {name: clone(rule) for name, rule in self.rules.items()}

    def notifications_snapshot(self) -> list:
        with self._cond:
            return [clone(n) for n in self.received_notifications]

    def active_ask_count(self) -> int:
        with self._cond:
            return len(self._ask_futures)

    @property
    def notifications_open(self) -> bool:
        with self._cond:
            return bool(self._stream_open and self._notifications_call is not None)

    # -- channel / subscription / stream ----------------------------------

    def _open_channel(self) -> None:
        options = (
            ("grpc.max_send_message_length", 4 * 1024 * 1024),
            ("grpc.max_receive_message_length", 4 * 1024 * 1024),
        )
        self._channel = grpc.insecure_channel(self.socket_uri, options=options)
        self._stub = ui_pb2_grpc.UIStub(self._channel)
        self._channel_closed = False

    def _require_stub(self):
        with self._cond:
            if self._stub is None or self._channel_closed:
                raise MockDaemonError("MockDaemon is not connected")
            return self._stub

    def subscribe(self):
        """Call Subscribe and verify the server returned the exact payload."""
        stub = self._require_stub()
        cfg = self.build_client_config()
        reply = stub.Subscribe(cfg, timeout=self.timeout)
        reply_clone = clone(reply)
        if serialize(reply_clone) != serialize(cfg):
            raise MockDaemonError(
                "Subscribe returned a ClientConfig different from the one sent "
                f"(sent={len(serialize(cfg))} bytes, got={len(serialize(reply_clone))} bytes)"
            )
        with self._cond:
            self.last_subscribed_request = clone(cfg)
            self.last_subscribe_reply = clone(reply_clone)
            self.subscribed_config = clone(reply_clone)
            self.rules = {
                r.name: clone(r) for r in reply_clone.rules if getattr(r, "name", "")
            }
            self._stream_started = True
            self._cond.notify_all()
        self._print(
            "[subscribe] OK "
            f"name={cfg.name} version={cfg.version} "
            f"firewall_running={bool(cfg.isFirewallRunning)} rules={list(self.rules)}"
        )
        return reply_clone

    def _reply_iterator(self, reply_queue: queue.Queue, stop_event: threading.Event):
        while not stop_event.is_set():
            try:
                item = reply_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            if item is None or stop_event.is_set():
                break
            yield item

    def start_notifications(self):
        """Open the bidi Notifications stream and start its reader thread."""
        stub = self._require_stub()
        if self._notifications_call is not None:
            self.disconnect_notifications()
        with self._cond:
            stop_event = threading.Event()
            reply_queue: queue.Queue = queue.Queue()
            call = stub.Notifications(
                self._reply_iterator(reply_queue, stop_event), timeout=None
            )
            self._stream_stop = stop_event
            self._reply_queue = reply_queue
            self._notifications_call = call
            self._stream_open = True
            self._last_stream_error = None
            reader = threading.Thread(
                target=self._notification_reader,
                args=(call,),
                name="mock-daemon-notifications",
                daemon=True,
            )
            self._reader_thread = reader
            self._cond.notify_all()
        reader.start()
        self._print("[notifications] stream opened")
        return call

    def _notification_reader(self, call) -> None:
        error: Optional[BaseException] = None
        try:
            for notification in call:
                self._on_notification(notification)
        except grpc.RpcError as exc:
            error = exc
        except Exception as exc:  # pragma: no cover - defensive
            error = exc
        finally:
            with self._cond:
                was_stopping = bool(
                    self._stream_stop is not None and self._stream_stop.is_set()
                )
                if self._notifications_call is call:
                    self._notifications_call = None
                    self._reader_thread = None
                    self._reply_queue = None
                    self._stream_stop = None
                    self._stream_open = False
                    self._stream_started = True
                    self._last_stream_error = error
                    self._cond.notify_all()
            if error is not None and self.verbose and not was_stopping:
                code_name = ""
                try:
                    code_name = error.code().name
                except Exception:
                    pass
                if code_name != "CANCELLED":
                    self._print(f"[notifications] stream ended: {error}")

    def disconnect_notifications(self, timeout: float = 2.0) -> None:
        """Cancel the Notifications stream (simulates a daemon disconnect)."""
        with self._cond:
            call = self._notifications_call
            reader = self._reader_thread
            stop_event = self._stream_stop
            reply_queue = self._reply_queue
            if stop_event is not None:
                stop_event.set()
        if reply_queue is not None:
            try:
                reply_queue.put_nowait(None)
            except Exception:
                pass
        if call is not None:
            try:
                call.cancel()
            except Exception:
                pass
        if (
            reader is not None
            and reader is not threading.current_thread()
            and reader.is_alive()
        ):
            reader.join(timeout=timeout)
        with self._cond:
            if call is not None and self._notifications_call is call:
                self._notifications_call = None
                self._reader_thread = None
                self._reply_queue = None
                self._stream_stop = None
                self._stream_open = False
                self._cond.notify_all()

    def start(self):
        """Connect, Subscribe, and open the Notifications stream."""
        with self._cond:
            if self._channel is not None and not self._channel_closed:
                raise MockDaemonError("MockDaemon is already started")
        self._closing = False
        try:
            self._open_channel()
            self.subscribe()
            self.start_notifications()
        except Exception:
            self.close()
            raise
        return self

    def connect(self):
        return self.start()

    def reconnect(self):
        """Rebuild channel if needed, re-Subscribe (rules resync), reopen stream."""
        self._closing = False
        self.disconnect_notifications()
        with self._cond:
            need_channel = self._channel is None or self._channel_closed
        if need_channel:
            self._open_channel()
        self.subscribe()
        self.start_notifications()
        return self

    def close(self) -> None:
        with self._cond:
            self._closing = True
            active_asks = list(self._ask_futures)
        self.disconnect_notifications()
        for future in active_asks:
            try:
                future.cancel()
            except Exception:
                pass
        with self._cond:
            channel = self._channel
            self._channel = None
            self._stub = None
            self._channel_closed = True
        if channel is not None:
            try:
                channel.close()
            except Exception:
                pass

    def __enter__(self):
        return self.start()

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    # -- notification handling / reply injection --------------------------

    def _next_reply_code_locked(self) -> tuple[int, str]:
        while self.reply_codes:
            item = self.reply_codes.popleft()
            if isinstance(item, (tuple, list)):
                code = item[0]
                data = item[1] if len(item) > 1 else ""
            else:
                code = item
                data = ""
            code_int = int(code)
            if code_int != int(ui_pb2.OK) and not data:
                data = "mock daemon error"
            return code_int, str(data)
        if self._next_reply_error:
            self._next_reply_error = False
            data = self._next_reply_error_data or "mock daemon error"
            return int(ui_pb2.ERROR), data
        return int(ui_pb2.OK), ""

    def _apply_notification_locked(self, notification) -> bool:
        changed = False
        notif_type = int(notification.type)
        if notif_type == int(ui_pb2.CHANGE_RULE):
            for rule in notification.rules:
                if getattr(rule, "name", ""):
                    self.rules[rule.name] = clone(rule)
                    changed = True
        elif notif_type in (
            int(ui_pb2.ENABLE_RULE),
            int(ui_pb2.DISABLE_RULE),
        ):
            for rule in notification.rules:
                if getattr(rule, "name", ""):
                    self.rules[rule.name] = clone(rule)
                    changed = True
        elif notif_type == int(ui_pb2.DELETE_RULE):
            for rule in notification.rules:
                if getattr(rule, "name", "") and rule.name in self.rules:
                    del self.rules[rule.name]
                    changed = True
        return changed

    def _enqueue_reply_locked(self, reply) -> bool:
        if (
            self._reply_queue is None
            or not self._stream_open
            or self._notifications_call is None
        ):
            return False
        self._reply_queue.put(clone(reply))
        return True

    def _on_notification(self, notification) -> None:
        notif = clone(notification)
        reply_sent = None
        rules_changed = False
        with self._cond:
            self.received_notifications.append(clone(notif))
            notification_id = int(notif.id)
            if notification_id:
                self._notifications_by_id[notification_id] = clone(notif)
            if self.auto_reply:
                code, data = self._next_reply_code_locked()
                if int(code) == int(ui_pb2.OK):
                    rules_changed = self._apply_notification_locked(notif)
                reply = ui_pb2.NotificationReply(
                    id=notif.id, code=code, data=data
                )
                if self._enqueue_reply_locked(reply):
                    reply_sent = reply
            self._cond.notify_all()

        self._print(f"[notification] {describe_notification(notif)}")
        if reply_sent is not None:
            self._print(
                "[notification] auto-reply "
                f"id={int(reply_sent.id)} code={reply_code_name(reply_sent.code)}"
            )
        if rules_changed:
            self._print("[rules] daemon state:\n" + describe_rules(self.rules_snapshot()))

    def set_auto_reply(self, enabled: bool) -> None:
        with self._cond:
            self.auto_reply = bool(enabled)
            self._cond.notify_all()

    def set_next_reply_error(
        self, enabled: bool = True, data: Optional[str] = None
    ) -> None:
        """Make the next auto-reply an ERROR (or clear the flag)."""
        with self._cond:
            self._next_reply_error = bool(enabled)
            if data is not None:
                self._next_reply_error_data = str(data)
            elif enabled:
                self._next_reply_error_data = "mock daemon error"
            self._cond.notify_all()

    def queue_reply_code(self, code, data: str = "") -> None:
        with self._cond:
            self.reply_codes.append((int(code), str(data)))
            self._cond.notify_all()

    def reply(
        self,
        notification_id: int,
        code=ui_pb2.OK,
        data: str = "",
        *,
        apply: Optional[bool] = None,
    ) -> bool:
        """Send a NotificationReply for ``notification_id`` manually."""
        code_int = int(code)
        with self._cond:
            notification = self._notifications_by_id.get(int(notification_id))
            should_apply = (
                code_int == int(ui_pb2.OK) if apply is None else bool(apply)
            )
            if notification is not None and should_apply:
                self._apply_notification_locked(notification)
            reply = ui_pb2.NotificationReply(
                id=int(notification_id), code=code_int, data=str(data or "")
            )
            if not self._enqueue_reply_locked(reply):
                raise MockDaemonError("Notifications stream is not open")
            self._cond.notify_all()
        return True

    # -- notification / rule waiters --------------------------------------

    def wait_for_notification(
        self,
        predicate=None,
        timeout: float = 5.0,
        *,
        start: int = 0,
    ):
        if predicate is None:
            predicate = lambda _n: True
        elif isinstance(predicate, int):
            wanted = int(predicate)
            predicate = lambda n, w=wanted: int(n.type) == w
        deadline = time.monotonic() + float(timeout)
        with self._cond:
            while True:
                notifications = self.received_notifications
                index = min(max(0, int(start)), len(notifications))
                for notification in notifications[index:]:
                    if predicate(notification):
                        return clone(notification)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        "Timed out waiting for daemon notification "
                        f"(received {len(notifications)} so far)"
                    )
                self._cond.wait(min(remaining, 0.25))

    def wait_for_rule(
        self,
        name: str,
        predicate=None,
        timeout: float = 5.0,
    ):
        deadline = time.monotonic() + float(timeout)
        with self._cond:
            while True:
                rule = self.rules.get(name)
                if rule is not None and (
                    predicate is None or predicate(rule)
                ):
                    return clone(rule)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(
                        f"Timed out waiting for rule {name!r} in mock daemon"
                    )
                self._cond.wait(min(remaining, 0.25))

    # -- RPC convenience methods ------------------------------------------

    def ping(self, request_id: int = 0):
        stub = self._require_stub()
        request = ui_pb2.PingRequest(id=int(request_id))
        return stub.Ping(request, timeout=self.timeout)

    def post_alert(self, alert):
        stub = self._require_stub()
        return stub.PostAlert(clone(alert), timeout=self.timeout)

    def send_askrule(self, connection):
        """Send AskRule without blocking; returns a grpc.Future."""
        stub = self._require_stub()
        request = clone(connection)
        with self._cond:
            future = stub.AskRule.future(request, timeout=None)
            self._ask_futures.add(future)

        def _done(fut):
            self._ask_done(fut)

        try:
            future.add_done_callback(_done)
        except Exception:
            # Very old grpc versions: fall back to a waiter thread.
            def _wait_done():
                try:
                    fut.result()
                except Exception:
                    pass
                self._ask_done(fut)

            threading.Thread(target=_wait_done, daemon=True).start()
        return future

    def _unique_rule_name_locked(self, base: str) -> str:
        """Emulate OpenSnitch setUniqueName() for persisted AskRule results."""
        name = str(base or "")
        if name not in self.rules:
            return name
        suffix = 2
        while f"{name}-{suffix}" in self.rules:
            suffix += 1
        return f"{name}-{suffix}"

    def _persist_ask_rule_locked(self, rule):
        stored = clone(rule)
        stored.name = self._unique_rule_name_locked(stored.name)
        self.rules[stored.name] = clone(stored)
        return clone(stored)

    def _ask_done(self, future) -> None:
        rule = None
        error = None
        try:
            rule = future.result()
        except Exception as exc:
            error = exc
        updated = None
        with self._cond:
            self._ask_futures.discard(future)
            if (
                rule is not None
                and getattr(rule, "duration", "") != DURATION_ONCE
                and getattr(rule, "name", "")
            ):
                updated = self._persist_ask_rule_locked(rule)
            self._cond.notify_all()
        if rule is not None:
            self._print(f"[ask] resolved rule:\n{rule}")
            if updated is not None:
                self._print(
                    f"[ask] added {updated.name!r} to daemon rules "
                    f"(duration={rule.duration!r})"
                )
            else:
                self._print(
                    f"[ask] duration={rule.duration!r}; rule not persisted by helper "
                    "(AskRule result handled by daemon)"
                )
            if self.verbose and updated is not None:
                self._print("[rules] daemon state:\n" + describe_rules(self.rules_snapshot()))
        elif self.verbose:
            self._print(f"[ask] request ended without a rule: {error or 'cancelled'}")


# ---------------------------------------------------------------------------
# Standalone CLI for manual GUI testing
# ---------------------------------------------------------------------------


_SAMPLE_ASKS = (
    ("firefox", "example.com", "93.184.216.34", 443, "tcp"),
    ("firefox", "1.2.3.4", "1.2.3.4", 443, "tcp"),
    ("chromium", "example.org", "93.184.216.34", 443, "tcp"),
    ("curl", "example.com", "93.184.216.34", 80, "tcp"),
    ("krunner", "example.com", "93.184.216.34", 443, "tcp"),
)

_HELP_TEXT = """Commands:
  ask [app] [host|ip] [ip] [port] [proto]   send a pending AskRule (default: firefox example.com)
  ping [id]                                send PingRequest (id defaults to auto-increment)
  alert [text]                             send a PostAlert
  rules                                    print in-memory daemon rules
  notifications                            print received Notifications
  state                                    print connection/pending state
  disconnect                               cancel the Notifications stream (simulate daemon drop)
  reconnect                                re-Subscribe and reopen Notifications
  help                                     show this help
  quit / exit                              close and exit"""


def _parse_ask_command(tokens: Sequence[str]):
    app = tokens[0] if len(tokens) >= 1 else "firefox"
    target = tokens[1] if len(tokens) >= 2 else "example.com"
    host = "" if _is_ip(target) else target
    dst_ip = target if _is_ip(target) else None
    port = 443
    protocol = "tcp"
    for token in tokens[2:]:
        low = token.lower()
        if low in ("tcp", "udp"):
            protocol = low
        elif token.isdigit():
            port = int(token)
        elif _is_ip(token):
            dst_ip = token
        else:
            host = token
    if dst_ip is None:
        dst_ip = HOST_IPS.get((host or "").lower(), "93.184.216.34")
    return make_connection(
        app,
        host,
        dst_ip=dst_ip,
        dst_host=host,
        dst_port=port,
        protocol=protocol,
    )


def _validate_socket_path_text(path: str) -> None:
    if not path:
        return
    if any(unicodedata.category(ch) == "Cc" for ch in path):
        raise ValueError("Control character in unix socket path")
    try:
        path.encode("utf-8", "strict")
    except UnicodeEncodeError as exc:
        raise ValueError("Unix socket path is not valid UTF-8") from exc


def _decode_uri_component(value: str) -> str:
    try:
        decoded = unquote(value, encoding="utf-8", errors="strict")
    except (UnicodeError, ValueError) as exc:
        raise ValueError("Invalid percent-encoded UTF-8 in unix socket URI") from exc
    _validate_socket_path_text(decoded)
    return decoded


def _socket_path_for_cli(socket_uri: str) -> str:
    """Extract the filesystem path from the unix URI forms gRPC accepts.

    Malformed percent escapes, non-UTF-8 bytes and control characters
    (especially a percent-encoded NUL, which gRPC would truncate at) raise
    ValueError so the caller fails closed.  Never hand an unvalidated path to
    a raw-path fallback.
    """
    uri = (socket_uri or "").strip()
    if not uri:
        return ""
    if uri.startswith("/"):
        raw = uri.split("#", 1)[0].split("?", 1)[0]
        return _decode_uri_component(raw)
    try:
        parts = urlsplit(uri)
    except Exception as exc:
        raise ValueError("Invalid unix socket URI") from exc
    if parts.scheme.lower() != "unix":
        return ""
    path = _decode_uri_component(parts.path or "")
    if not path:
        # Handle percent-encoded absolute paths placed in the authority
        # component (for example unix://%2Ftmp%2Fosui.sock).
        netloc = _decode_uri_component(parts.netloc or "")
        if netloc:
            path = netloc
    if not path:
        return ""
    # Defense in depth: after percent-decoding a previously encoded ? or #
    # could hide the real path from the comparison below.
    path = path.split("#", 1)[0].split("?", 1)[0]
    _validate_socket_path_text(path)
    return path


def _normalized_socket_variants(path: str) -> list[str]:
    variants: list[str] = []
    current = path
    for _ in range(3):
        if not current:
            break
        if current not in variants:
            _validate_socket_path_text(current)
            variants.append(current)
        decoded = _decode_uri_component(current)
        if decoded == current:
            break
        current = decoded
    if current and current not in variants:
        _validate_socket_path_text(current)
        variants.append(current)
    return variants


def _is_real_osui_socket(socket_uri: str) -> bool:
    try:
        path = _socket_path_for_cli(socket_uri)
    except Exception:
        # Invalid encodings or control bytes can be interpreted differently
        # (or truncated at NUL) by gRPC; treat them as unsafe.
        return True
    if not path:
        return False
    try:
        variants = _normalized_socket_variants(path)
    except Exception:
        return True
    try:
        target_abs = os.path.normcase(os.path.abspath(REAL_OSUI_SOCKET_PATH))
        target_real = os.path.normcase(os.path.realpath(target_abs))
    except Exception:
        return True
    for variant in variants:
        try:
            absolute = os.path.normcase(os.path.abspath(variant))
            real = os.path.normcase(os.path.realpath(absolute))
        except Exception:
            # If normalization/realpath fails we cannot prove this is not the
            # live socket; fail closed.
            return True
        if absolute == target_abs or real == target_real:
            return True
    return False


def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Mock OpenSnitch daemon for Gatekeeper testing"
    )
    parser.add_argument(
        "--socket",
        default=DEFAULT_SOCKET_URI,
        help=f"Gatekeeper UI unix socket URI (default: {DEFAULT_SOCKET_URI})",
    )
    parser.add_argument(
        "--allow-real-socket",
        action="store_true",
        help=f"allow connecting to the live OpenSnitch socket ({REAL_OSUI_SOCKET_PATH})",
    )
    parser.add_argument(
        "--ping-every",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="send a PingRequest periodically (0 disables)",
    )
    parser.add_argument(
        "--ask-every",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="send a synthetic AskRule periodically (0 disables)",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="do not print notifications/state"
    )
    parser.add_argument(
        "--exit-on-eof",
        action="store_true",
        help="exit when stdin reaches EOF (default: keep running)",
    )
    args = parser.parse_args(argv)

    if _is_real_osui_socket(args.socket) and not args.allow_real_socket:
        print(
            "Error: refusing to connect to the live OpenSnitch socket "
            f"{REAL_OSUI_SOCKET_PATH}; pass --allow-real-socket to override",
            file=sys.stderr,
        )
        return 2
    for flag, value in (
        ("--ping-every", args.ping_every),
        ("--ask-every", args.ask_every),
    ):
        if not math.isfinite(value) or value < 0:
            print(
                f"Error: {flag} must be a finite non-negative number of seconds",
                file=sys.stderr,
            )
            return 2

    daemon = MockDaemon(
        socket_uri=args.socket,
        verbose=not args.quiet,
    )
    try:
        daemon.start()
    except Exception as exc:
        print(f"Error: could not connect to {args.socket}: {exc}", file=sys.stderr)
        return 1

    print(f"Mock daemon connected to {args.socket}")
    print("In-memory daemon rules:\n" + describe_rules(daemon.rules_snapshot()))
    print(_HELP_TEXT, flush=True)

    stop_event = threading.Event()
    next_ping_id = [1]
    ask_index = [0]
    alert_index = [1]

    def do_ping(request_id: Optional[int] = None) -> None:
        if request_id is None:
            request_id = next_ping_id[0]
            next_ping_id[0] += 1
        try:
            reply = daemon.ping(request_id)
            print(f"[ping] sent id={request_id} reply id={reply.id}", flush=True)
        except Exception as exc:
            print(f"[ping] failed: {exc}", flush=True)

    def do_ask(connection) -> None:
        try:
            daemon.send_askrule(connection)
            print(
                "[ask] pending request sent: "
                f"app={connection.process_path} -> "
                f"{connection.dst_host or connection.dst_ip}:{connection.dst_port}/"
                f"{connection.protocol} "
                f"(active asks={daemon.active_ask_count()})",
                flush=True,
            )
        except Exception as exc:
            print(f"[ask] failed: {exc}", flush=True)

    def do_sample_ask() -> None:
        app, host, ip, port, proto = _SAMPLE_ASKS[ask_index[0] % len(_SAMPLE_ASKS)]
        ask_index[0] += 1
        connection = make_connection(
            app,
            host,
            dst_ip=ip,
            dst_host=host if not _is_ip(host) else "",
            dst_port=port,
            protocol=proto,
        )
        do_ask(connection)

    def do_alert(text: str) -> None:
        alert = make_alert(
            text or f"Mock alert #{alert_index[0]}",
            alert_id=alert_index[0],
            connection=make_connection("firefox", "example.com"),
        )
        alert_index[0] += 1
        try:
            reply = daemon.post_alert(alert)
            print(f"[alert] sent; MsgResponse id={reply.id}", flush=True)
        except Exception as exc:
            print(f"[alert] failed: {exc}", flush=True)

    def handle_command(line: str) -> bool:
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            print(f"Invalid command: {exc}", flush=True)
            return True
        if not tokens:
            return True
        command = tokens[0].lower()
        if command in ("quit", "exit"):
            stop_event.set()
            return False
        if command in ("help", "?"):
            print(_HELP_TEXT, flush=True)
        elif command == "ping":
            request_id = None
            if len(tokens) > 1:
                try:
                    request_id = int(tokens[1], 0)
                except ValueError:
                    print("Usage: ping [id]", flush=True)
                    return True
            do_ping(request_id)
        elif command == "ask":
            try:
                connection = _parse_ask_command(tokens[1:])
            except Exception as exc:
                print(f"Could not build connection: {exc}", flush=True)
                return True
            do_ask(connection)
        elif command == "alert":
            do_alert(" ".join(tokens[1:]))
        elif command == "rules":
            print(
                "[rules] in-memory daemon rules:\n"
                + describe_rules(daemon.rules_snapshot()),
                flush=True,
            )
        elif command == "notifications":
            snapshot = daemon.notifications_snapshot()
            print(f"[notifications] {len(snapshot)} received:", flush=True)
            for notification in snapshot:
                print("  " + describe_notification(notification), flush=True)
        elif command == "state":
            print(
                "[state] "
                f"socket={args.socket} stream_open={daemon.notifications_open} "
                f"successful_subscribe={daemon.subscribed_config is not None} "
                f"active_asks={daemon.active_ask_count()} "
                f"received_notifications={len(daemon.notifications_snapshot())}",
                flush=True,
            )
        elif command == "disconnect":
            daemon.disconnect_notifications()
            print("[notifications] stream disconnected", flush=True)
        elif command == "reconnect":
            try:
                daemon.reconnect()
                print(
                    "[notifications] reconnected; rules: "
                    + ", ".join(daemon.rules_snapshot().keys()),
                    flush=True,
                )
            except Exception as exc:
                print(f"[reconnect] failed: {exc}", flush=True)
        else:
            print(f"Unknown command {command!r}; type 'help'", flush=True)
        return True

    def stdin_loop() -> None:
        try:
            for raw_line in sys.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                if not handle_command(line):
                    break
        except (OSError, ValueError):
            pass
        if args.exit_on_eof:
            stop_event.set()

    stdin_thread = threading.Thread(
        target=stdin_loop, name="mock-daemon-stdin", daemon=True
    )
    stdin_thread.start()

    next_ping = (
        time.monotonic() + args.ping_every if args.ping_every > 0 else None
    )
    next_ask = time.monotonic() + args.ask_every if args.ask_every > 0 else None

    try:
        while not stop_event.wait(0.05):
            now = time.monotonic()
            if next_ping is not None and now >= next_ping:
                do_ping()
                next_ping = time.monotonic() + args.ping_every
            if next_ask is not None and now >= next_ask:
                do_sample_ask()
                next_ask = time.monotonic() + args.ask_every
    except KeyboardInterrupt:
        pass
    finally:
        print("Closing mock daemon...", flush=True)
        daemon.close()
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    return run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
