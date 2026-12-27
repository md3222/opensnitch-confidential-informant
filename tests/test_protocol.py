"""Integration tests for the Gatekeeper gRPC server with a mock OpenSnitch daemon."""

from __future__ import annotations

import ast
import asyncio
import concurrent.futures
import contextlib
import io
import json
import os
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import grpc

from gatekeeper.daemon_server import (
    AlreadyRunningError,
    AsyncGatekeeperService,
    GatekeeperServer,
    GatekeeperService,
    SocketSetupError,
    socket_path_from_uri,
    socket_uri_from_path,
)
from gatekeeper.proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_TIMED,
    DURATION_UNTIL_RESTART,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_PORT,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    RULE_TYPE_LIST,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    UI_DURATIONS,
    clone,
    is_valid_go_duration,
    serialize,
    ui_pb2,
    ui_pb2_grpc,
)
from gatekeeper.rules import (
    SCOPE_APP,
    SCOPE_DOMAIN,
    SCOPE_ENDPOINT,
    SCOPE_HOST,
    build_rule,
    delete_stub,
    regexp_domain_pattern,
    with_enabled,
)
from tools.mock_daemon import (
    MockDaemon,
    MockDaemonError,
    default_client_config,
    make_alert,
    make_connection,
    run_cli,
)


def wait_until(predicate, timeout: float = 5.0, interval: float = 0.01, label: str = "condition"):
    deadline = time.monotonic() + float(timeout)
    last_error = None
    while True:
        try:
            value = predicate()
        except Exception as exc:  # pragma: no cover - diagnostic path
            last_error = exc
            value = False
        if value:
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"Timed out waiting for {label}"
                + (f" (last error: {last_error!r})" if last_error else "")
            )
        time.sleep(interval)


def call_in_thread(fn):
    future = concurrent.futures.Future()

    def runner():
        try:
            future.set_result(fn())
        except BaseException as exc:  # pragma: no cover - diagnostic path
            future.set_exception(exc)

    threading.Thread(target=runner, daemon=True).start()
    return future


class EventLog:
    def __init__(self):
        self._cond = threading.Condition()
        self.events = []

    def sink(self, name: str, payload: object) -> None:
        with self._cond:
            self.events.append((name, payload))
            self._cond.notify_all()

    def mark(self) -> int:
        with self._cond:
            return len(self.events)

    def names(self, since: int = 0) -> list:
        with self._cond:
            return [name for name, _ in self.events[since:]]

    def all(self, since: int = 0) -> list:
        with self._cond:
            return list(self.events[since:])

    def payloads(self, name: str, since: int = 0) -> list:
        with self._cond:
            return [payload for event_name, payload in self.events[since:] if event_name == name]

    def find(self, name: str, since: int = 0) -> list:
        return self.payloads(name, since=since)

    def wait_for(self, predicate, timeout: float = 5.0, since: int = 0):
        deadline = time.monotonic() + float(timeout)
        with self._cond:
            while True:
                for index in range(since, len(self.events)):
                    name, payload = self.events[index]
                    if predicate(name, payload):
                        return payload
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    seen = [name for name, _ in self.events[since:]]
                    raise AssertionError(
                        f"Timed out waiting for event; events since {since}: {seen}"
                    )
                self._cond.wait(min(remaining, 0.25))

    def wait_name(self, name: str, timeout: float = 5.0, since: int = 0):
        return self.wait_for(lambda n, _p: n == name, timeout=timeout, since=since)


def rich_client_config():
    cfg = ui_pb2.ClientConfig(
        id=77,
        name="opensnitchd-e2e",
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
        logLevel=2,
    )
    allow_firefox = ui_pb2.Rule(
        name="allow-firefox",
        enabled=True,
        precedence=False,
        nolog=False,
        action=ACTION_ALLOW,
        duration=DURATION_ALWAYS,
        created=1700000000,
        description="Firefox can use the internet — Always",
    )
    allow_firefox.operator.type = RULE_TYPE_SIMPLE
    allow_firefox.operator.operand = OPERAND_PROCESS_PATH
    allow_firefox.operator.data = "/usr/lib/firefox/firefox"
    deny_krunner = ui_pb2.Rule(
        name="deny-krunner",
        enabled=True,
        precedence=False,
        nolog=False,
        action=ACTION_DENY,
        duration=DURATION_ALWAYS,
        created=1700000001,
        description="KRunner is blocked from using the internet — Always",
    )
    deny_krunner.operator.type = RULE_TYPE_SIMPLE
    deny_krunner.operator.operand = OPERAND_PROCESS_PATH
    deny_krunner.operator.data = "/usr/bin/krunner"
    cfg.rules.extend([allow_firefox, deny_krunner])

    cfg.systemFirewall.Enabled = True
    cfg.systemFirewall.Version = 20240101
    fw_chains = cfg.systemFirewall.SystemRules.add()
    fw_rule = fw_chains.Rule
    fw_rule.Table = "filter"
    fw_rule.Chain = "output"
    fw_rule.UUID = "11111111-2222-3333-4444-555555555555"
    fw_rule.Enabled = True
    fw_rule.Position = 1
    fw_rule.Description = "test system firewall rule"
    fw_rule.Parameters = "meta mark set 1"
    fw_rule.Target = "accept"
    fw_rule.TargetParameters = ""
    chain = fw_chains.Chains.add()
    chain.Name = "output"
    chain.Table = "filter"
    chain.Family = "inet"
    chain.Priority = "0"
    chain.Type = "filter"
    chain.Hook = "output"
    chain.Policy = "accept"
    return cfg


def make_basic_rule(
    name: str,
    action: str = ACTION_ALLOW,
    duration: str = DURATION_ALWAYS,
    path: str = "/usr/lib/firefox/firefox",
    created: int = 1700000000,
) -> object:
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        precedence=False,
        nolog=False,
        action=action,
        duration=duration,
        created=created,
    )
    rule.operator.type = RULE_TYPE_SIMPLE
    rule.operator.operand = OPERAND_PROCESS_PATH
    rule.operator.data = path
    return rule


def find_rule(server, name: str):
    for rule in server.service.get_rules():
        if rule.name == name:
            return rule
    return None


def rule_names(server) -> set:
    return {r.name for r in server.service.get_rules()}


def rule_bytes_map(server) -> dict:
    return {r.name: serialize(r) for r in server.service.get_rules()}


def mock_rule_bytes_map(daemon) -> dict:
    return {name: serialize(rule) for name, rule in daemon.rules_snapshot().items()}


class GatekeeperTestBase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="gk-test-")
        self.addCleanup(self._tmpdir.cleanup)
        self.tmpdir = self._tmpdir.name
        self.runtime_dir = os.path.join(self.tmpdir, "xdg-runtime")
        os.makedirs(self.runtime_dir, mode=0o700)
        self._old_xdg = os.environ.get("XDG_RUNTIME_DIR")
        os.environ["XDG_RUNTIME_DIR"] = self.runtime_dir
        self.addCleanup(self._restore_xdg)
        self.socket_path = os.path.join(self.tmpdir, "osui.sock")
        self.socket_uri = "unix://" + self.socket_path
        self.events = EventLog()
        self._servers = []
        self._daemons = []
        self.addCleanup(self._cleanup_resources)

    def _restore_xdg(self):
        if self._old_xdg is None:
            os.environ.pop("XDG_RUNTIME_DIR", None)
        else:
            os.environ["XDG_RUNTIME_DIR"] = self._old_xdg

    def _cleanup_resources(self):
        for daemon in reversed(self._daemons):
            try:
                daemon.close()
            except Exception:
                pass
        for server in reversed(self._servers):
            try:
                server.stop()
            except Exception:
                pass

    def start_server(self, *, socket_uri=None, event_sink=None):
        server = GatekeeperServer(
            socket_uri=socket_uri or self.socket_uri,
            event_sink=event_sink if event_sink is not None else self.events.sink,
        )
        self._servers.append(server)
        server.start()
        return server

    def start_daemon(self, *, socket_uri=None, wait_online=True, **kwargs):
        mark = self.events.mark()
        daemon = MockDaemon(
            socket_uri=socket_uri or self.socket_uri,
            verbose=False,
            **kwargs,
        )
        self._daemons.append(daemon)
        daemon.start()
        if wait_online:
            self.events.wait_for(
                lambda n, _p: n == "node_online",
                timeout=5.0,
                since=mark,
            )
        return daemon


class ProtocolIntegrationTests(GatekeeperTestBase):
    def test_pending_group_identity_distinguishes_interpreter_scripts(self):
        service = GatekeeperService()
        script_a = make_connection(
            "/bin/bash",
            "example.com",
            args=["/bin/bash", "/home/user/a.sh"],
        )
        same_a = make_connection(
            "/bin/bash",
            "example.com",
            args=["/bin/bash", "/home/user/a.sh"],
        )
        script_b = make_connection(
            "/bin/bash",
            "example.com",
            args=["/bin/bash", "/home/user/b.sh"],
        )
        inline_a = make_connection(
            "/bin/bash",
            "example.com",
            args=["/bin/bash", "-c", "echo a"],
        )
        inline_b = make_connection(
            "/bin/bash",
            "example.com",
            args=["/bin/bash", "-c", "echo b"],
        )
        firefox = make_connection(
            "/usr/bin/firefox",
            "example.com",
            args=["/usr/bin/firefox", "--new-window"],
        )
        self.assertEqual(
            service._connection_identity(script_a),
            service._connection_identity(same_a),
        )
        self.assertNotEqual(
            service._connection_identity(script_a),
            service._connection_identity(script_b),
        )
        self.assertNotEqual(
            service._connection_identity(inline_a),
            service._connection_identity(inline_b),
        )
        self.assertEqual(service._connection_identity(firefox), "/usr/bin/firefox")

    def test_subscribe_passthrough_byte_for_byte_and_initial_rules(self):
        server = self.start_server()
        cfg = rich_client_config()
        sent_bytes = serialize(cfg)
        daemon = self.start_daemon(client_config=cfg)

        self.assertEqual(serialize(daemon.last_subscribed_request), sent_bytes)
        self.assertEqual(serialize(daemon.last_subscribe_reply), sent_bytes)
        self.assertEqual(serialize(daemon.subscribed_config), sent_bytes)

        server_rules = server.service.get_rules()
        self.assertEqual(len(server_rules), 2)
        self.assertEqual(serialize(server_rules[0]), serialize(cfg.rules[0]))
        self.assertEqual(serialize(server_rules[1]), serialize(cfg.rules[1]))
        self.assertEqual(set(daemon.rules), {"allow-firefox", "deny-krunner"})
        self.assertEqual(serialize(daemon.rules["allow-firefox"]), serialize(cfg.rules[0]))
        self.assertEqual(serialize(daemon.rules["deny-krunner"]), serialize(cfg.rules[1]))

        status = server.service.primary_status()
        self.assertTrue(status["connected"])
        self.assertTrue(status["protected"])
        self.assertTrue(status["firewall_running"])
        self.assertTrue(status["is_firewall_running_field"])
        self.assertEqual(status["name"], cfg.name)
        self.assertEqual(status["version"], cfg.version)
        self.assertEqual(status["config"], cfg.config)
        self.assertEqual(json.loads(status["config"])["DefaultAction"], "deny")
        self.assertTrue(server.service.is_protected())

        node = server.service.node_snapshots()[0]
        self.assertTrue(node["online"])
        self.assertTrue(node["subscribed"])
        self.assertTrue(node["firewall_running"])
        self.assertEqual(node["name"], cfg.name)
        self.assertEqual(node["version"], cfg.version)
        self.assertEqual(node["rules_count"], 2)

        peer = server.service.primary_peer()
        with server.service._lock:
            stored_config = clone(server.service._nodes[peer].config)
        self.assertEqual(serialize(stored_config), sent_bytes)

        sub_payload = self.events.wait_for(lambda n, _p: n == "node_subscribed", timeout=2)
        self.assertEqual(sub_payload["name"], cfg.name)
        self.assertEqual(sub_payload["version"], cfg.version)
        self.assertTrue(sub_payload["firewall_running"])
        self.assertEqual(sub_payload["rules_count"], 2)
        self.assertTrue(sub_payload["subscribed"])

        # Mock default config also has the required deny default and rules.
        default_cfg = default_client_config()
        self.assertEqual(json.loads(default_cfg.config)["DefaultAction"], "deny")
        self.assertTrue(default_cfg.isFirewallRunning)
        self.assertEqual(
            {r.name for r in default_cfg.rules}, {"allow-firefox", "deny-krunner"}
        )

    def test_ping_arbitrary_uint64_ids_and_post_alert(self):
        server = self.start_server()
        daemon = self.start_daemon()

        for request_id in (
            0,
            1,
            7,
            42,
            2**32 + 9,
            2**63 + 12345,
            2**64 - 1,
        ):
            with self.subTest(request_id=request_id):
                reply = daemon.ping(request_id)
                self.assertEqual(reply.id, request_id)
                self.assertEqual(
                    serialize(reply), serialize(ui_pb2.PingReply(id=request_id))
                )

        conn = make_connection("firefox", "example.com")
        alert = make_alert("hello alert", alert_id=99, connection=conn)
        mark = self.events.mark()
        response = daemon.post_alert(alert)
        self.assertEqual(response.id, 0)
        self.assertEqual(serialize(response), serialize(ui_pb2.MsgResponse(id=0)))
        payload = self.events.wait_for(lambda n, _p: n == "alert", timeout=3, since=mark)
        self.assertEqual(serialize(payload["alert"]), serialize(alert))
        self.assertIn("peer", payload)
        self.assertLessEqual(payload["time"], time.time())

        # Both Ping and PostAlert are implemented (not UNIMPLEMENTED); the
        # remaining three RPCs are exercised by start_daemon() and other tests.
        self.assertTrue(hasattr(server.service, "Subscribe"))
        self.assertTrue(hasattr(server.service, "Notifications"))
        self.assertTrue(hasattr(server.service, "AskRule"))

    def test_rule_add_edit_complete_payload_and_delayed_reply(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial_names = rule_names(server)
        self.assertEqual(initial_names, {"allow-firefox", "deny-krunner"})

        conn = make_connection("firefox", "example.com")
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=sorted(initial_names),
            created=1700000100,
        )
        rule.description = "Custom description stays on wire"

        daemon.set_auto_reply(False)
        mark = self.events.mark()
        start = len(daemon.received_notifications)
        future = call_in_thread(lambda: server.service.add_rule(rule))
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule.name for r in n.rules),
            timeout=5.0,
            start=start,
        )
        self.assertEqual(notif.type, ui_pb2.CHANGE_RULE)
        self.assertEqual(len(notif.rules), 1)
        sent = notif.rules[0]
        self.assertEqual(serialize(sent), serialize(rule))
        self.assertTrue(sent.enabled)
        self.assertFalse(sent.precedence)
        self.assertFalse(sent.nolog)
        self.assertEqual(sent.action, ACTION_ALLOW)
        self.assertEqual(sent.duration, DURATION_ALWAYS)
        self.assertEqual(sent.created, 1700000100)
        self.assertEqual(sent.description, "Custom description stays on wire")
        self.assertEqual(sent.operator.type, RULE_TYPE_SIMPLE)
        self.assertEqual(sent.operator.operand, OPERAND_PROCESS_PATH)
        self.assertEqual(sent.operator.data, "/usr/lib/firefox/firefox")
        self.assertEqual(len(sent.operator.list), 0)

        time.sleep(0.2)
        self.assertFalse(future.done())
        self.assertNotIn(rule.name, rule_names(server))
        self.assertNotIn(rule.name, daemon.rules)

        daemon.reply(notif.id, ui_pb2.OK)
        result = future.result(timeout=5.0)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(serialize(result.rule), serialize(rule))
        self.assertEqual(serialize(find_rule(server, rule.name)), serialize(rule))
        self.assertEqual(serialize(daemon.rules[rule.name]), serialize(rule))
        self.events.wait_for(
            lambda n, p: n == "rules_changed"
            and any(r.name == rule.name for r in p.get("rules", [])),
            timeout=3.0,
            since=mark,
        )

        # Edit an existing rule into a complete list-operator variant.
        endpoint_rule = build_rule(
            make_connection("firefox", "example.com"),
            ACTION_DENY,
            DURATION_UNTIL_RESTART,
            scope=SCOPE_ENDPOINT,
            existing_names=sorted(rule_names(server)),
            created=1700000200,
        )
        endpoint_rule.name = "allow-firefox"
        endpoint_rule.description = "Edited endpoint rule"
        before_edit = rule_bytes_map(server)
        self.assertEqual(serialize(find_rule(server, "allow-firefox")), before_edit["allow-firefox"])

        daemon.set_auto_reply(False)
        start = len(daemon.received_notifications)
        future = call_in_thread(lambda: server.service.edit_rule(endpoint_rule))
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == "allow-firefox" for r in n.rules),
            timeout=5.0,
            start=start,
        )
        sent = notif.rules[0]
        self.assertEqual(serialize(sent), serialize(endpoint_rule))
        self.assertTrue(sent.enabled)
        self.assertFalse(sent.precedence)
        self.assertFalse(sent.nolog)
        self.assertEqual(sent.action, ACTION_DENY)
        self.assertEqual(sent.duration, DURATION_UNTIL_RESTART)
        self.assertEqual(sent.created, 1700000200)
        self.assertEqual(sent.operator.type, RULE_TYPE_LIST)
        self.assertEqual(
            [op.operand for op in sent.operator.list],
            [
                OPERAND_PROCESS_PATH,
                OPERAND_DEST_IP,
                OPERAND_DEST_PORT,
                OPERAND_PROTOCOL,
            ],
        )
        self.assertEqual(
            [op.data for op in sent.operator.list],
            ["/usr/lib/firefox/firefox", "93.184.216.34", "443", "tcp"],
        )

        time.sleep(0.2)
        self.assertFalse(future.done())
        self.assertEqual(
            serialize(find_rule(server, "allow-firefox")), before_edit["allow-firefox"]
        )

        daemon.reply(notif.id, ui_pb2.OK)
        result = future.result(timeout=5.0)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(serialize(result.rule), serialize(endpoint_rule))
        self.assertEqual(
            serialize(find_rule(server, "allow-firefox")), serialize(endpoint_rule)
        )
        self.assertEqual(
            serialize(daemon.rules["allow-firefox"]), serialize(endpoint_rule)
        )
        # Editing replaced the existing rule rather than duplicating it.
        self.assertEqual(len(server.service.get_rules()), len(before_edit))
        self.assertIn(rule.name, rule_names(server))

    def test_rule_error_and_timeout_leave_state_unchanged(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial = rule_bytes_map(server)
        initial_mock = mock_rule_bytes_map(daemon)
        conn = make_connection("firefox", "example.com")

        rule_error = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=list(initial),
            created=1700000300,
        )
        mark = self.events.mark()
        daemon.set_next_reply_error(True, data="simulated rejection")
        result = server.service.add_rule(rule_error)
        self.assertFalse(result.ok)
        self.assertIn("simulated rejection", result.error or "")
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertEqual(mock_rule_bytes_map(daemon), initial_mock)
        self.assertNotIn("rules_changed", self.events.names(since=mark))

        daemon.set_auto_reply(False)
        rule_timeout = build_rule(
            conn,
            ACTION_DENY,
            DURATION_ONCE,
            scope=SCOPE_APP,
            existing_names=list(initial),
            created=1700000400,
        )
        original_send = server.service.send_notification

        def short_send(notification, peer=None, timeout=0.25):
            return original_send(notification, peer=peer, timeout=0.25)

        server.service.send_notification = short_send
        try:
            started = time.monotonic()
            result = server.service.add_rule(rule_timeout)
            elapsed = time.monotonic() - started
        finally:
            server.service.send_notification = original_send

        self.assertFalse(result.ok)
        self.assertTrue(result.error)
        self.assertRegex(
            (result.error or "").lower(),
            r"tim|confirm|reply",
        )
        self.assertGreaterEqual(elapsed, 0.15)
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertEqual(mock_rule_bytes_map(daemon), initial_mock)
        self.assertNotIn("rules_changed", self.events.names(since=mark))

        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule_timeout.name for r in n.rules),
            timeout=3.0,
        )
        self.assertFalse(future_done_for_rule(daemon, rule_timeout.name))
        # A late reply for the timed-out waiter is ignored by the server.
        daemon.reply(notif.id, ui_pb2.OK, apply=False)
        time.sleep(0.1)
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertEqual(mock_rule_bytes_map(daemon), initial_mock)
        self.assertNotIn(rule_timeout.name, rule_names(server))

        # Server stays healthy; a normal OK mutation succeeds afterwards.
        daemon.set_auto_reply(True)
        result = server.service.add_rule(rule_timeout)
        self.assertTrue(result.ok, result.error)
        self.assertIn(rule_timeout.name, rule_names(server))
        self.assertEqual(
            serialize(find_rule(server, rule_timeout.name)), serialize(rule_timeout)
        )

    def test_toggle_delete_wait_for_ok_and_restore(self):
        server = self.start_server()
        daemon = self.start_daemon()
        allow = clone(find_rule(server, "allow-firefox"))
        deny = clone(find_rule(server, "deny-krunner"))

        # DISABLE_RULE blocks until OK, then updates state.
        daemon.set_auto_reply(False)
        start = len(daemon.received_notifications)
        mark = self.events.mark()
        future = call_in_thread(lambda: server.service.toggle_rule("allow-firefox", False))
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.DISABLE_RULE
            and len(n.rules) == 1
            and n.rules[0].name == "allow-firefox",
            timeout=5.0,
            start=start,
        )
        expected_disabled = with_enabled(allow, False)
        self.assertEqual(serialize(notif.rules[0]), serialize(expected_disabled))
        self.assertFalse(notif.rules[0].enabled)
        self.assertEqual(notif.rules[0].action, allow.action)
        self.assertEqual(notif.rules[0].duration, allow.duration)
        self.assertEqual(serialize(notif.rules[0].operator), serialize(allow.operator))

        time.sleep(0.15)
        self.assertFalse(future.done())
        self.assertTrue(find_rule(server, "allow-firefox").enabled)

        daemon.reply(notif.id, ui_pb2.OK)
        result = future.result(timeout=5.0)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(serialize(result.rule), serialize(expected_disabled))
        self.assertFalse(find_rule(server, "allow-firefox").enabled)
        self.assertFalse(daemon.rules["allow-firefox"].enabled)
        self.events.wait_for(
            lambda n, p: n == "rules_changed"
            and any(
                r.name == "allow-firefox" and not r.enabled
                for r in p.get("rules", [])
            ),
            timeout=3.0,
            since=mark,
        )

        # ENABLE_RULE with ERROR reply leaves state disabled.
        daemon.set_auto_reply(True)
        daemon.set_next_reply_error(True, data="enable denied")
        start = len(daemon.received_notifications)
        result = server.service.toggle_rule("allow-firefox", True)
        self.assertFalse(result.ok)
        self.assertIn("enable denied", result.error or "")
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.ENABLE_RULE
            and len(n.rules) == 1
            and n.rules[0].name == "allow-firefox",
            timeout=3.0,
            start=start,
        )
        self.assertEqual(serialize(notif.rules[0]), serialize(allow))
        self.assertFalse(find_rule(server, "allow-firefox").enabled)
        self.assertFalse(daemon.rules["allow-firefox"].enabled)

        # ENABLE_RULE succeeds and updates state.
        start = len(daemon.received_notifications)
        result = server.service.toggle_rule("allow-firefox", True)
        self.assertTrue(result.ok, result.error)
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.ENABLE_RULE
            and len(n.rules) == 1
            and n.rules[0].name == "allow-firefox",
            timeout=3.0,
            start=start,
        )
        self.assertTrue(notif.rules[0].enabled)
        self.assertTrue(find_rule(server, "allow-firefox").enabled)
        self.assertTrue(daemon.rules["allow-firefox"].enabled)

        # DELETE_RULE sends stub rule, blocks until OK, then removes.
        daemon.set_auto_reply(False)
        start = len(daemon.received_notifications)
        future = call_in_thread(lambda: server.service.delete_rule("deny-krunner"))
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.DELETE_RULE
            and len(n.rules) == 1
            and n.rules[0].name == "deny-krunner",
            timeout=5.0,
            start=start,
        )
        stub = notif.rules[0]
        self.assertEqual(serialize(stub), serialize(delete_stub("deny-krunner")))
        self.assertFalse(stub.enabled)
        self.assertEqual(stub.action, "")
        self.assertEqual(stub.duration, "")
        self.assertEqual(stub.operator.type, "")
        self.assertEqual(stub.operator.operand, "")
        self.assertEqual(stub.operator.data, "")

        time.sleep(0.15)
        self.assertFalse(future.done())
        self.assertIsNotNone(find_rule(server, "deny-krunner"))

        daemon.reply(notif.id, ui_pb2.OK)
        result = future.result(timeout=5.0)
        self.assertTrue(result.ok, result.error)
        self.assertEqual(serialize(result.rule), serialize(deny))
        self.assertIsNone(find_rule(server, "deny-krunner"))
        self.assertNotIn("deny-krunner", daemon.rules)

        # DELETE_RULE on ERROR leaves the rule present.
        daemon.set_auto_reply(True)
        daemon.set_next_reply_error(True, data="delete denied")
        start = len(daemon.received_notifications)
        result = server.service.delete_rule("allow-firefox")
        self.assertFalse(result.ok)
        self.assertIn("delete denied", result.error or "")
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.DELETE_RULE
            and len(n.rules) == 1
            and n.rules[0].name == "allow-firefox",
            timeout=3.0,
            start=start,
        )
        self.assertEqual(serialize(notif.rules[0]), serialize(delete_stub("allow-firefox")))
        self.assertIsNotNone(find_rule(server, "allow-firefox"))
        self.assertIn("allow-firefox", daemon.rules)

        # restore_rule re-adds the full saved rule via CHANGE_RULE.
        start = len(daemon.received_notifications)
        result = server.service.restore_rule(deny)
        self.assertTrue(result.ok, result.error)
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and len(n.rules) == 1
            and n.rules[0].name == "deny-krunner",
            timeout=3.0,
            start=start,
        )
        self.assertEqual(serialize(notif.rules[0]), serialize(deny))
        self.assertEqual(serialize(result.rule), serialize(deny))
        self.assertEqual(serialize(find_rule(server, "deny-krunner")), serialize(deny))
        self.assertEqual(serialize(daemon.rules["deny-krunner"]), serialize(deny))

    def test_notification_reply_correlation_and_unique_ids(self):
        server = self.start_server()
        daemon = self.start_daemon()

        # Unique, monotonic ids across rapid notifications.
        start = len(daemon.received_notifications)
        for index in range(20):
            notif = ui_pb2.Notification(type=ui_pb2.LOG_LEVEL, data=f"rapid-{index}")
            result = server.service.send_notification(notif, timeout=3.0)
            self.assertTrue(result.ok, result.error)
        ids = [
            n.id
            for n in daemon.notifications_snapshot()[start:]
            if n.type == ui_pb2.LOG_LEVEL
        ]
        self.assertEqual(len(ids), 20)
        self.assertEqual(len(set(ids)), 20)
        self.assertTrue(all(0 < value < 2**64 for value in ids))
        self.assertTrue(all(b > a for a, b in zip(ids, ids[1:])))

        # Two concurrent calls resolved out of order by matching reply id.
        daemon.set_auto_reply(False)
        existing = sorted(rule_names(server))
        rule_a = build_rule(
            make_connection("firefox", "example.com"),
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=existing,
            created=1700000500,
        )
        rule_b = build_rule(
            make_connection("chromium", "example.org"),
            ACTION_ALLOW,
            DURATION_UNTIL_RESTART,
            scope=SCOPE_HOST,
            existing_names=existing,
            created=1700000501,
        )
        self.assertNotEqual(rule_a.name, rule_b.name)
        start = len(daemon.received_notifications)
        future_a = call_in_thread(lambda: server.service.add_rule(rule_a))
        future_b = call_in_thread(lambda: server.service.add_rule(rule_b))
        notif_a = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule_a.name for r in n.rules),
            timeout=5.0,
            start=start,
        )
        notif_b = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule_b.name for r in n.rules),
            timeout=5.0,
            start=start,
        )
        self.assertNotEqual(notif_a.id, notif_b.id)

        daemon.reply(notif_b.id, ui_pb2.OK)
        result_b = future_b.result(timeout=5.0)
        self.assertTrue(result_b.ok, result_b.error)
        self.assertEqual(result_b.rule.name, rule_b.name)
        time.sleep(0.1)
        self.assertFalse(future_a.done())
        self.assertIn(rule_b.name, rule_names(server))
        self.assertNotIn(rule_a.name, rule_names(server))

        daemon.reply(notif_a.id, ui_pb2.OK)
        result_a = future_a.result(timeout=5.0)
        self.assertTrue(result_a.ok, result_a.error)
        self.assertEqual(result_a.rule.name, rule_a.name)
        self.assertIn(rule_a.name, rule_names(server))
        self.assertIn(rule_b.name, rule_names(server))

        # Unsolicited/unknown-id replies are ignored and cannot resolve a
        # pending call; the correct id still works.
        existing = sorted(rule_names(server))
        rule_c = build_rule(
            make_connection("curl", "example.com"),
            ACTION_DENY,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=existing,
            created=1700000502,
        )
        start = len(daemon.received_notifications)
        future_c = call_in_thread(lambda: server.service.add_rule(rule_c))
        notif_c = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule_c.name for r in n.rules),
            timeout=5.0,
            start=start,
        )
        daemon.reply(notif_c.id + 999999, ui_pb2.OK)
        daemon.reply(0, ui_pb2.ERROR, apply=False)
        time.sleep(0.15)
        self.assertFalse(future_c.done())
        self.assertNotIn(rule_c.name, rule_names(server))
        daemon.reply(notif_c.id, ui_pb2.OK)
        result_c = future_c.result(timeout=5.0)
        self.assertTrue(result_c.ok, result_c.error)
        self.assertIn(rule_c.name, rule_names(server))
        self.assertEqual(serialize(daemon.rules[rule_c.name]), serialize(rule_c))

    def test_askrule_pending_frozen_over_half_second_grouping_no_auto_decision(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial = rule_bytes_map(server)
        initial_mock = mock_rule_bytes_map(daemon)
        mark = self.events.mark()

        conn1 = make_connection(
            "firefox", "example.com", process_id=1001, src_port=40001
        )
        conn2 = make_connection(
            "firefox", "example.com", process_id=1002, src_port=40002
        )
        conn3 = make_connection(
            "chromium",
            "example.org",
            dst_ip="93.184.216.35",
            process_id=1003,
            src_port=40003,
        )
        future1 = daemon.send_askrule(conn1)
        future2 = daemon.send_askrule(conn2)
        future3 = daemon.send_askrule(conn3)

        wait_until(
            lambda: server.service.pending_count() == 3,
            timeout=5.0,
            label="three pending AskRule prompts",
        )
        snapshot = server.service.pending_snapshot()
        self.assertEqual(len(snapshot), 3)
        tokens = {info.token for info in snapshot}
        self.assertEqual(len(tokens), 3)
        conn_bytes = {
            serialize(info.connection) for info in snapshot
        }
        self.assertEqual(
            conn_bytes,
            {serialize(conn1), serialize(conn2), serialize(conn3)},
        )
        groups = {}
        for info in snapshot:
            groups.setdefault(info.group_key, []).append(info)
        self.assertEqual(len(groups), 2)
        duplicate_groups = [items for items in groups.values() if len(items) == 2]
        self.assertEqual(len(duplicate_groups), 1)
        self.assertEqual(duplicate_groups[0][0].group_key, duplicate_groups[0][1].group_key)
        self.assertEqual(len([v for v in groups.values() if len(v) == 1]), 1)

        added = self.events.payloads("pending_added", since=mark)
        self.assertEqual(len(added), 3)
        self.assertEqual({info.token for info in added}, tokens)

        started = time.monotonic()
        time.sleep(0.6)
        self.assertGreaterEqual(time.monotonic() - started, 0.5)
        self.assertEqual(server.service.pending_count(), 3)
        self.assertEqual(
            {info.token for info in server.service.pending_snapshot()}, tokens
        )
        self.assertFalse(future1.done())
        self.assertFalse(future2.done())
        self.assertFalse(future3.done())
        self.assertEqual(len(daemon.received_notifications), 0)
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertEqual(mock_rule_bytes_map(daemon), initial_mock)
        self.assertEqual(server.service.get_missed(), [])
        self.assertEqual(self.events.payloads("pending_removed", since=mark), [])

        # Cleanup: cancel all pending prompts.
        for future in (future1, future2, future3):
            self.assertTrue(future.cancel())
        wait_until(
            lambda: server.service.pending_count() == 0,
            timeout=5.0,
            label="pending prompts cancelled",
        )

    def test_askrule_resolution_durations_scopes_grouping_no_change_rule(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial_names = rule_names(server)
        initial_bytes = rule_bytes_map(server)
        mark = self.events.mark()

        dup1 = make_connection(
            "firefox", "example.com", process_id=2001, src_port=41001
        )
        dup2 = make_connection(
            "firefox", "example.com", process_id=2002, src_port=41002
        )
        host_conn = make_connection(
            "chromium", "docs.example.org", dst_ip="93.184.216.35", process_id=2010
        )
        domain_conn = make_connection(
            "curl", "api.example.co.uk", dst_ip="93.184.216.36", process_id=2011
        )
        endpoint_conn = make_connection(
            "krunner", "1.2.3.4", dst_port=8443, protocol="udp", process_id=2012
        )

        futures = {
            "dup1": daemon.send_askrule(dup1),
            "dup2": daemon.send_askrule(dup2),
            "host": daemon.send_askrule(host_conn),
            "domain": daemon.send_askrule(domain_conn),
            "endpoint": daemon.send_askrule(endpoint_conn),
        }
        wait_until(
            lambda: server.service.pending_count() == 5,
            timeout=5.0,
            label="five pending AskRule prompts",
        )
        snapshot = server.service.pending_snapshot()
        token_by_connection = {
            serialize(info.connection): info.token for info in snapshot
        }
        tokens = {
            key: token_by_connection[serialize(conn)]
            for key, conn in (
                ("dup1", dup1),
                ("dup2", dup2),
                ("host", host_conn),
                ("domain", domain_conn),
                ("endpoint", endpoint_conn),
            )
        }
        self.assertEqual(len(set(tokens.values())), 5)
        self.assertEqual(len(daemon.received_notifications), 0)

        # Grouped duplicate prompts resolve together with a "once" rule.
        result_once = server.service.resolve_pending(
            [tokens["dup1"], tokens["dup2"]],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
        )
        self.assertTrue(result_once.ok, result_once.error)
        rule_once = result_once.rule
        self.assertEqual(rule_once.duration, DURATION_ONCE)
        self.assertEqual(rule_once.action, ACTION_ALLOW)
        self.assertEqual(rule_once.operator.type, RULE_TYPE_SIMPLE)
        self.assertEqual(rule_once.operator.operand, OPERAND_PROCESS_PATH)
        self.assertEqual(rule_once.operator.data, "/usr/lib/firefox/firefox")
        self.assertNotIn(rule_once.name, initial_names)
        received1 = futures["dup1"].result(timeout=5.0)
        received2 = futures["dup2"].result(timeout=5.0)
        self.assertEqual(serialize(received1), serialize(rule_once))
        self.assertEqual(serialize(received2), serialize(rule_once))
        wait_until(
            lambda: daemon.active_ask_count() == 3,
            timeout=5.0,
            label="two grouped ask callbacks complete",
        )
        self.assertEqual(server.service.pending_count(), 3)
        # "once" is not cached on the server or persisted by the mock.
        self.assertNotIn(rule_once.name, rule_names(server))
        self.assertEqual(rule_bytes_map(server), initial_bytes)
        self.assertNotIn(rule_once.name, daemon.rules)

        # "until restart" + host scope -> operator list + server/mock cache.
        result_host = server.service.resolve_pending(
            [tokens["host"]],
            ACTION_ALLOW,
            DURATION_UNTIL_RESTART,
            scope=SCOPE_HOST,
        )
        self.assertTrue(result_host.ok, result_host.error)
        rule_host = result_host.rule
        self.assertEqual(rule_host.duration, DURATION_UNTIL_RESTART)
        self.assertEqual(rule_host.action, ACTION_ALLOW)
        self.assertEqual(rule_host.operator.type, RULE_TYPE_LIST)
        host_children = {op.operand: op for op in rule_host.operator.list}
        self.assertEqual(
            set(host_children), {OPERAND_PROCESS_PATH, OPERAND_DEST_HOST}
        )
        self.assertEqual(host_children[OPERAND_PROCESS_PATH].data, "/usr/bin/chromium")
        self.assertEqual(host_children[OPERAND_DEST_HOST].type, RULE_TYPE_SIMPLE)
        self.assertEqual(host_children[OPERAND_DEST_HOST].data, "docs.example.org")
        received_host = futures["host"].result(timeout=5.0)
        self.assertEqual(serialize(received_host), serialize(rule_host))
        self.assertEqual(
            serialize(find_rule(server, rule_host.name)), serialize(rule_host)
        )
        mock_host = daemon.wait_for_rule(rule_host.name, timeout=3.0)
        self.assertEqual(serialize(mock_host), serialize(rule_host))
        wait_until(
            lambda: daemon.active_ask_count() == 2,
            timeout=5.0,
            label="host ask callback complete",
        )
        self.assertEqual(server.service.pending_count(), 2)
        self.events.wait_for(
            lambda n, p: n == "rules_changed"
            and any(r.name == rule_host.name for r in p.get("rules", [])),
            timeout=3.0,
            since=mark,
        )

        # "always" + domain scope + deny action.
        result_domain = server.service.resolve_pending(
            [tokens["domain"]],
            ACTION_DENY,
            DURATION_ALWAYS,
            scope=SCOPE_DOMAIN,
        )
        self.assertTrue(result_domain.ok, result_domain.error)
        rule_domain = result_domain.rule
        self.assertEqual(rule_domain.duration, DURATION_ALWAYS)
        self.assertEqual(rule_domain.action, ACTION_DENY)
        self.assertEqual(rule_domain.operator.type, RULE_TYPE_LIST)
        domain_children = {op.operand: op for op in rule_domain.operator.list}
        self.assertEqual(domain_children[OPERAND_DEST_HOST].type, RULE_TYPE_REGEXP)
        self.assertEqual(
            domain_children[OPERAND_DEST_HOST].data,
            regexp_domain_pattern("example.co.uk"),
        )
        received_domain = futures["domain"].result(timeout=5.0)
        self.assertEqual(serialize(received_domain), serialize(rule_domain))
        self.assertEqual(
            serialize(find_rule(server, rule_domain.name)), serialize(rule_domain)
        )
        mock_domain = daemon.wait_for_rule(rule_domain.name, timeout=3.0)
        self.assertEqual(serialize(mock_domain), serialize(rule_domain))
        wait_until(
            lambda: daemon.active_ask_count() == 1,
            timeout=5.0,
            label="domain ask callback complete",
        )

        # "always" + endpoint scope (process + dest ip/port/protocol).
        result_endpoint = server.service.resolve_pending(
            [tokens["endpoint"]],
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_ENDPOINT,
        )
        self.assertTrue(result_endpoint.ok, result_endpoint.error)
        rule_endpoint = result_endpoint.rule
        self.assertEqual(rule_endpoint.duration, DURATION_ALWAYS)
        self.assertEqual(rule_endpoint.action, ACTION_ALLOW)
        self.assertEqual(rule_endpoint.operator.type, RULE_TYPE_LIST)
        self.assertEqual(
            [op.operand for op in rule_endpoint.operator.list],
            [
                OPERAND_PROCESS_PATH,
                OPERAND_DEST_IP,
                OPERAND_DEST_PORT,
                OPERAND_PROTOCOL,
            ],
        )
        self.assertEqual(
            [op.data for op in rule_endpoint.operator.list],
            ["/usr/bin/krunner", "1.2.3.4", "8443", "udp"],
        )
        received_endpoint = futures["endpoint"].result(timeout=5.0)
        self.assertEqual(serialize(received_endpoint), serialize(rule_endpoint))
        self.assertEqual(
            serialize(find_rule(server, rule_endpoint.name)), serialize(rule_endpoint)
        )
        mock_endpoint = daemon.wait_for_rule(rule_endpoint.name, timeout=3.0)
        self.assertEqual(serialize(mock_endpoint), serialize(rule_endpoint))
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="all ask callbacks complete",
        )

        self.assertEqual(server.service.pending_count(), 0)
        self.assertEqual(server.service.get_missed(), [])
        final_names = rule_names(server)
        self.assertTrue(initial_names.issubset(final_names))
        self.assertNotIn(rule_once.name, final_names)
        self.assertEqual(
            final_names,
            initial_names | {rule_host.name, rule_domain.name, rule_endpoint.name},
        )
        self.assertEqual(set(daemon.rules_snapshot()), final_names)
        for name in (rule_host.name, rule_domain.name, rule_endpoint.name):
            self.assertEqual(
                serialize(daemon.rules[name]), serialize(find_rule(server, name))
            )

        # AskRule returns the rule directly: no CHANGE_RULE notification sent.
        self.assertEqual(len(daemon.received_notifications), 0)

        added = self.events.payloads("pending_added", since=mark)
        removed = self.events.payloads("pending_removed", since=mark)
        self.assertEqual(len(added), 5)
        self.assertEqual({info.token for info in added}, set(tokens.values()))
        self.assertEqual(len(removed), 5)
        self.assertEqual(
            {payload["token"] for payload in removed}, set(tokens.values())
        )
        for payload in removed:
            self.assertEqual(payload["reason"], "decided")
            self.assertFalse(payload["missed"])

    def test_resolve_pending_reserves_unique_names_and_rejects_mixed_groups(self):
        server = self.start_server()
        daemon = self.start_daemon()
        future_1 = daemon.send_askrule(make_connection("firefox", "example.com"))
        future_2 = daemon.send_askrule(make_connection("firefox", "example.org"))
        wait_until(
            lambda: server.service.pending_count() == 2,
            timeout=5.0,
            label="two pending ask groups",
        )
        snapshot = server.service.pending_snapshot()
        self.assertEqual(len({info.group_key for info in snapshot}), 2)
        token_1, token_2 = snapshot[0].token, snapshot[1].token

        # Tokens from different groups/peers cannot be decided as one batch.
        mixed = server.service.resolve_pending(
            [token_1, token_2], ACTION_ALLOW, DURATION_ONCE, scope=SCOPE_APP
        )
        self.assertFalse(mixed.ok)
        self.assertIn("different pending groups", mixed.error or "")
        self.assertEqual(server.service.pending_count(), 2)

        # Resolve both before either AskRule thread updates the rule cache:
        # generated rule names must still be unique.
        result_1 = server.service.resolve_pending(
            [token_1], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        result_2 = server.service.resolve_pending(
            [token_2], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(result_1.ok, result_1.error)
        self.assertTrue(result_2.ok, result_2.error)
        self.assertNotEqual(result_1.rule.name, result_2.rule.name)
        returned = {future_1.result(timeout=5.0).name, future_2.result(timeout=5.0).name}
        self.assertEqual(returned, {result_1.rule.name, result_2.rule.name})
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="both ask callbacks complete",
        )
        server_names = set(rule_names(server))
        self.assertIn(result_1.rule.name, server_names)
        self.assertIn(result_2.rule.name, server_names)

    def test_resolve_pending_rejects_invalid_duration_action_and_stale_tokens(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial = rule_bytes_map(server)
        conn = make_connection("firefox", "example.com")
        future = daemon.send_askrule(conn)
        wait_until(
            lambda: server.service.pending_count() == 1,
            timeout=5.0,
            label="pending ask prompt",
        )
        token = server.service.pending_snapshot()[0].token

        invalid_cases = [
            ([token], ACTION_ALLOW, "5m", SCOPE_APP, "duration"),
            ([token], ACTION_ALLOW, "", SCOPE_APP, "duration"),
            ([token], "bogus", DURATION_ONCE, SCOPE_APP, "action"),
            ([token], ACTION_ALLOW, DURATION_ALWAYS, "bogus", "scope"),
            ([999999], ACTION_ALLOW, DURATION_ONCE, SCOPE_APP, "unknown"),
            ([], ACTION_ALLOW, DURATION_ONCE, SCOPE_APP, "empty"),
        ]
        for tokens, action, duration, scope, label in invalid_cases:
            with self.subTest(label=label, duration=duration, action=action, scope=scope):
                result = server.service.resolve_pending(
                    tokens, action, duration, scope=scope
                )
                self.assertFalse(result.ok)
                self.assertTrue(result.error)
                self.assertEqual(server.service.pending_count(), 1)
                self.assertFalse(future.done())
                self.assertEqual(rule_bytes_map(server), initial)
                self.assertEqual(len(daemon.received_notifications), 0)
                self.assertEqual(server.service.get_missed(), [])

        # Valid explicit decision succeeds.
        result = server.service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ONCE, scope=SCOPE_APP
        )
        self.assertTrue(result.ok, result.error)
        rule = result.rule
        self.assertEqual(rule.duration, DURATION_ONCE)
        received = future.result(timeout=5.0)
        self.assertEqual(serialize(received), serialize(rule))
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="ask callback complete",
        )
        self.assertEqual(server.service.pending_count(), 0)
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertNotIn(rule.name, daemon.rules)
        self.assertEqual(len(daemon.received_notifications), 0)

        # Stale token fails cleanly and fabricates nothing.
        stale = server.service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertFalse(stale.ok)
        self.assertTrue(stale.error)
        self.assertEqual(server.service.pending_count(), 0)
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertEqual(server.service.get_missed(), [])
        self.assertEqual(len(daemon.received_notifications), 0)

    def test_resolve_pending_ignore_stale_skips_cancelled_tokens(self):
        server = self.start_server()
        daemon = self.start_daemon()
        conn = make_connection("firefox", "example.com")
        future_1 = daemon.send_askrule(conn)
        future_2 = daemon.send_askrule(conn)
        wait_until(
            lambda: server.service.pending_count() == 2,
            timeout=5.0,
            label="two duplicate pending tokens",
        )
        tokens = sorted(info.token for info in server.service.pending_snapshot())
        self.assertEqual(len(tokens), 2)

        # Default strict behavior is unchanged: a partly stale batch fails.
        strict = server.service.resolve_pending(
            [tokens[0], 999999], ACTION_ALLOW, DURATION_ONCE, scope=SCOPE_APP
        )
        self.assertFalse(strict.ok)
        self.assertEqual(server.service.pending_count(), 2)

        first = server.service.resolve_pending(
            [tokens[0], 999999],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(first.ok, first.error)
        self.assertEqual(first.resolved_tokens, 1)
        self.assertEqual(server.service.pending_count(), 1)
        self.assertEqual(
            server.service.pending_snapshot()[0].token, tokens[1]
        )

        second = server.service.resolve_pending(
            [tokens[1], 888888, 777777],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(second.ok, second.error)
        self.assertEqual(second.resolved_tokens, 1)
        self.assertEqual(server.service.pending_count(), 0)

        for future in (future_1, future_2):
            rule = future.result(timeout=5.0)
            self.assertEqual(rule.action, ACTION_ALLOW)
            self.assertEqual(rule.duration, DURATION_ONCE)
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="duplicate asks finalized",
        )

        # A batch containing only stale tokens is a harmless no-op.
        all_stale = server.service.resolve_pending(
            [999999, 888888],
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(all_stale.ok, all_stale.error)
        self.assertIsNone(all_stale.rule)
        self.assertEqual(all_stale.resolved_tokens, 0)

    def test_resolve_pending_groups_shares_rules_and_fails_atomically(self):
        server = self.start_server()
        daemon = self.start_daemon()
        future_dns = daemon.send_askrule(
            make_connection("firefox", "example.com", process_id=7001)
        )
        future_ip = daemon.send_askrule(
            make_connection("firefox", "93.184.216.34", process_id=7001)
        )
        wait_until(
            lambda: server.service.pending_count() == 2,
            timeout=5.0,
            label="two matching pending groups",
        )
        tokens = sorted(info.token for info in server.service.pending_snapshot())
        # Mixing tokens from different pending groups in one raw group must
        # not silently apply the first connection's rule to both.
        mixed = server.service.resolve_pending_groups(
            [[tokens[0], tokens[1]]],
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
        )
        self.assertFalse(mixed.ok)
        self.assertIn("different pending groups", mixed.error or "")
        self.assertEqual(server.service.pending_count(), 2)
        before = set(daemon.rules_snapshot())
        result = server.service.resolve_pending_groups(
            [[tokens[0]], [tokens[1]]],
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.resolved_tokens, 2)
        self.assertEqual(result.resolved_groups, 2)
        # Persistent shared resolutions deliver the persistent rule exactly
        # once; the other entry gets a distinct one-time rule.
        self.assertEqual(len(result.rules), 2)
        rule_dns = future_dns.result(timeout=5.0)
        rule_ip = future_ip.result(timeout=5.0)
        self.assertNotEqual(rule_dns.name, rule_ip.name)
        self.assertEqual(
            {rule_dns.duration, rule_ip.duration},
            {DURATION_ALWAYS, DURATION_ONCE},
        )
        persistent = (
            rule_dns if rule_dns.duration == DURATION_ALWAYS else rule_ip
        )
        one_time = rule_dns if persistent is rule_ip else rule_ip
        self.assertEqual(result.rule.name, persistent.name)
        self.assertEqual(result.rule.duration, DURATION_ALWAYS)
        self.assertEqual(
            {r.name for r in result.rules},
            {persistent.name, one_time.name},
        )
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="shared-rule asks finalized",
        )
        after = set(daemon.rules_snapshot())
        self.assertEqual(after - before, {persistent.name})
        self.assertNotIn(one_time.name, daemon.rules)
        self.assertNotIn(persistent.name + "-2", daemon.rules)

        # Host scope cannot be built for the literal-IP group: fail atomically
        # without resolving either group or adding/removing rules.
        port_future_dns = daemon.send_askrule(
            make_connection("firefox", "example.com", process_id=7002)
        )
        port_future_ip = daemon.send_askrule(
            make_connection("firefox", "93.184.216.34", process_id=7002)
        )
        wait_until(
            lambda: server.service.pending_count() == 2,
            timeout=5.0,
            label="two pending groups for host-scope failure",
        )
        tokens = sorted(info.token for info in server.service.pending_snapshot())
        before_host = set(daemon.rules_snapshot())
        host_result = server.service.resolve_pending_groups(
            [[tokens[0]], [tokens[1]]],
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_HOST,
        )
        self.assertFalse(host_result.ok)
        self.assertIn("host name", host_result.error or "")
        self.assertEqual(server.service.pending_count(), 2)
        self.assertEqual(set(daemon.rules_snapshot()), before_host)
        self.assertFalse(port_future_dns.done())
        self.assertFalse(port_future_ip.done())
        self.assertEqual(server.service._reserved_rule_names, set())

        for future in (port_future_dns, port_future_ip):
            future.cancel()
        wait_until(
            lambda: server.service.pending_count() == 0,
            timeout=5.0,
            label="host-scope failure prompts cancelled",
        )

    def test_resolve_pending_grouped_persistent_gives_extras_unique_once_rules(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial_names = rule_names(server)
        conn1 = make_connection(
            "firefox", "example.com", process_id=2111, src_port=41111
        )
        conn2 = make_connection(
            "firefox", "example.com", process_id=2112, src_port=41112
        )
        future1 = daemon.send_askrule(conn1)
        future2 = daemon.send_askrule(conn2)
        wait_until(
            lambda: server.service.pending_count() == 2,
            timeout=5.0,
            label="two grouped pending asks",
        )
        snapshot = server.service.pending_snapshot()
        self.assertEqual(len({info.group_key for info in snapshot}), 1)
        tokens = sorted(info.token for info in snapshot)

        result = server.service.resolve_pending(
            tokens, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.resolved_tokens, 2)
        self.assertEqual(len(result.rules), 2)
        self.assertEqual(result.rule.duration, DURATION_ALWAYS)
        by_name = {r.name: r for r in result.rules}
        self.assertEqual(len(by_name), 2)
        self.assertEqual(
            {r.duration for r in by_name.values()},
            {DURATION_ALWAYS, DURATION_ONCE},
        )
        persistent = next(
            r for r in by_name.values() if r.duration == DURATION_ALWAYS
        )
        one_time = next(
            r for r in by_name.values() if r.duration == DURATION_ONCE
        )

        received = [
            future1.result(timeout=5.0),
            future2.result(timeout=5.0),
        ]
        self.assertEqual(
            {r.name for r in received}, {persistent.name, one_time.name}
        )
        self.assertEqual(
            {r.duration for r in received},
            {DURATION_ALWAYS, DURATION_ONCE},
        )
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="grouped persistent asks finalized",
        )
        wait_until(
            lambda: persistent.name in rule_names(server),
            timeout=5.0,
            label="persistent grouped rule cached",
        )
        self.assertIn(persistent.name, daemon.rules)
        self.assertNotIn(one_time.name, daemon.rules)
        # No hidden setUniqueName()-renamed persistent duplicate.
        self.assertNotIn(persistent.name + "-2", daemon.rules)
        self.assertEqual(
            set(daemon.rules) - initial_names,
            {persistent.name},
        )
        self.assertEqual(server.service._reserved_rule_names, set())

    def test_reserved_names_are_per_entry_and_block_conflicting_changes(self):
        service = GatekeeperService()

        class Context:
            def peer(self):
                return "unix:test-peer"

            def is_active(self):
                return True

            def add_callback(self, _callback):
                return True

        conn = make_connection("firefox", "example.com")
        first = service._ask_register(conn, Context())
        second = service._ask_register(conn, Context())
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        token1, entry1, peer1, connection1, group_key1 = first
        token2, entry2, peer2, connection2, group_key2 = second
        resolved = service.resolve_pending(
            [token1, token2], ACTION_ALLOW, DURATION_ONCE, scope=SCOPE_APP
        )
        self.assertTrue(resolved.ok, resolved.error)
        shared_name = resolved.rule.name
        # Shared once rule is reserved once per entry carrying it.
        self.assertIn((peer1, shared_name), service._reserved_rule_names)
        service._record_missed_cancelled(
            entry1, token1, peer1, connection1, group_key1, shared_name
        )
        self.assertIn((peer1, shared_name), service._reserved_rule_names)
        self.assertEqual(len(service.get_missed()), 1)
        service._record_missed_cancelled(
            entry1, token1, peer1, connection1, group_key1, shared_name
        )
        self.assertEqual(len(service.get_missed()), 1)
        service._record_missed_cancelled(
            entry2, token2, peer2, connection2, group_key2, shared_name
        )
        self.assertNotIn((peer1, shared_name), service._reserved_rule_names)
        self.assertEqual(len(service.get_missed()), 2)

    def test_reserved_pending_name_blocks_add_and_restore_until_released(self):
        server = self.start_server()
        daemon = self.start_daemon()
        peer_name = server.service.primary_peer()
        self.assertTrue(peer_name)

        class Context:
            def peer(self):
                return peer_name

            def is_active(self):
                return True

            def add_callback(self, _callback):
                return True

        conn = make_connection("firefox", "example.com")
        registered = server.service._ask_register(conn, Context())
        self.assertIsNotNone(registered)
        token, entry, peer, connection, group_key = registered
        resolved = server.service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(resolved.ok, resolved.error)
        reserved_name = resolved.rule.name
        self.assertIn((peer_name, reserved_name), server.service._reserved_rule_names)
        start = len(daemon.received_notifications)
        add_result = server.service.add_rule(clone(resolved.rule))
        self.assertFalse(add_result.ok)
        self.assertIn("reserved", (add_result.error or "").lower())
        restore_result = server.service.restore_rule(clone(resolved.rule))
        self.assertFalse(restore_result.ok)
        self.assertIn("reserved", (restore_result.error or "").lower())
        self.assertEqual(len(daemon.received_notifications), start)
        server.service._record_missed_cancelled(
            entry, token, peer, connection, group_key, reserved_name
        )
        self.assertNotIn(
            (peer_name, reserved_name), server.service._reserved_rule_names
        )
        # Once released, the same rule name can be added normally.
        added = server.service.add_rule(clone(resolved.rule))
        self.assertTrue(added.ok, added.error)
        self.assertIn(reserved_name, daemon.rules)

    def test_inflight_rule_add_reserves_name_against_pending_decisions(self):
        server = self.start_server()
        daemon = self.start_daemon()
        conn = make_connection("firefox", "example.com")
        existing = sorted(rule_names(server))
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=existing,
            created=1700001234,
        )
        daemon.set_auto_reply(False)
        start = len(daemon.received_notifications)
        add_future = call_in_thread(lambda: server.service.add_rule(rule))
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule.name for r in n.rules),
            timeout=5.0,
            start=start,
        )
        # While the add is in flight its name is reserved, so a pending
        # decision for the same app must generate a different rule name.
        ask_conn = make_connection("firefox", "example.org", process_id=2444)
        ask_future = daemon.send_askrule(ask_conn)
        wait_until(
            lambda: server.service.pending_count() == 1,
            timeout=5.0,
            label="pending ask while add in flight",
        )
        token = server.service.pending_snapshot()[0].token
        resolved = server.service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(resolved.ok, resolved.error)
        self.assertNotEqual(resolved.rule.name, rule.name)
        self.assertEqual(resolved.rule.name, rule.name + "-1")
        ask_result = ask_future.result(timeout=5.0)
        self.assertEqual(ask_result.name, resolved.rule.name)

        daemon.reply(notif.id, ui_pb2.OK)
        add_result = add_future.result(timeout=5.0)
        self.assertTrue(add_result.ok, add_result.error)
        daemon.set_auto_reply(True)
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="inflight add ask callback complete",
        )
        self.assertIn(rule.name, daemon.rules)
        self.assertIn(resolved.rule.name, daemon.rules)
        self.assertEqual(serialize(daemon.rules[rule.name]), serialize(rule))
        self.assertEqual(
            serialize(daemon.rules[resolved.rule.name]), serialize(resolved.rule)
        )

    def test_mock_daemon_set_unique_name_does_not_overwrite_existing_rules(self):
        daemon = MockDaemon(socket_uri="unix:///tmp/gatekeeper-unused-mock.sock")
        rule = make_basic_rule("duplicate-rule", ACTION_ALLOW, DURATION_ALWAYS)
        with daemon._cond:
            first = daemon._persist_ask_rule_locked(rule)
            second = daemon._persist_ask_rule_locked(rule)
            third = daemon._persist_ask_rule_locked(rule)
        self.assertEqual(first.name, "duplicate-rule")
        self.assertEqual(second.name, "duplicate-rule-2")
        self.assertEqual(third.name, "duplicate-rule-3")
        self.assertEqual(
            set(daemon.rules),
            {"allow-firefox", "deny-krunner", "duplicate-rule", "duplicate-rule-2", "duplicate-rule-3"},
        )
        self.assertEqual(
            serialize(daemon.rules["duplicate-rule"]), serialize(rule)
        )
        self.assertEqual(daemon.rules["duplicate-rule-2"].name, "duplicate-rule-2")

    def test_resolve_pending_rejects_str_bytes_containers_and_overflow(self):
        service = GatekeeperService()
        for bad in ("12", b"12", bytearray(b"12"), [float("inf")], [float("-inf")]):
            with self.subTest(kind="resolve_pending", bad=bad):
                result = service.resolve_pending(
                    bad,
                    ACTION_ALLOW,
                    DURATION_ONCE,
                    scope=SCOPE_APP,
                    ignore_stale=True,
                )
                self.assertFalse(result.ok)
                self.assertIn("Invalid pending token", result.error or "")
        for bad in (
            "12",
            b"12",
            bytearray(b"12"),
            ["12"],
            [b"12"],
            [[float("inf")]],
        ):
            with self.subTest(kind="resolve_pending_groups", bad=bad):
                result = service.resolve_pending_groups(
                    bad,
                    ACTION_ALLOW,
                    DURATION_ONCE,
                    scope=SCOPE_APP,
                    ignore_stale=True,
                )
                self.assertFalse(result.ok)
                self.assertIn("Invalid pending", result.error or "")

    def test_resolve_pending_refuses_after_shutdown_started(self):
        service = GatekeeperService()

        class Context:
            def peer(self):
                return "unix:test-peer"

            def is_active(self):
                return True

            def add_callback(self, _callback):
                return True

        conn = make_connection("firefox", "example.com")
        token, _entry, *_rest = service._ask_register(conn, Context())
        service._shutting_down = True
        result = service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertFalse(result.ok)
        self.assertIn("shutting down", (result.error or "").lower())
        self.assertEqual(service.pending_count(), 1)
        self.assertEqual(service._reserved_rule_names, set())

    def test_askrule_context_done_flag_cancels_decided_sync_rpc(self):
        service = GatekeeperService()

        class SyncContext:
            def __init__(self):
                self.peer_name = "unix:test-peer"
                self.callback = None

            def peer(self):
                return self.peer_name

            def is_active(self):
                return True

            def add_callback(self, callback):
                self.callback = callback
                return True

        conn = make_connection("firefox", "example.com")
        ctx = SyncContext()
        future = call_in_thread(lambda: service.AskRule(conn, ctx))
        wait_until(
            lambda: service.pending_count() == 1,
            timeout=5.0,
            label="sync ask pending",
        )
        token = service.pending_snapshot()[0].token
        resolved = service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(resolved.ok, resolved.error)
        self.assertIsNotNone(ctx.callback)
        # Simulate grpc reporting completion/cancellation while is_active()
        # has not yet observed it.
        ctx.callback()
        self.assertIsNone(future.result(timeout=5.0))
        self.assertNotIn(
            ("unix:test-peer", resolved.rule.name),
            service._reserved_rule_names,
        )
        missed = service.get_missed()
        self.assertEqual(len(missed), 1)
        self.assertEqual(missed[0].token, token)
        self.assertEqual(missed[0].reason, "cancelled")

    def test_askrule_context_done_callback_guards_async_rpc(self):
        async def scenario():
            service = AsyncGatekeeperService()

            class AsyncContext:
                def __init__(self):
                    self.callback = None

                def peer(self):
                    return "unix:test-peer"

                def cancelled(self):
                    return False

                def done(self):
                    return False

                def add_done_callback(self, callback):
                    self.callback = callback

            conn = make_connection("firefox", "example.com")
            ctx = AsyncContext()
            task = asyncio.create_task(service.AskRule(conn, ctx))
            for _ in range(500):
                if service.pending_count() == 1:
                    break
                await asyncio.sleep(0)
            self.assertEqual(service.pending_count(), 1)
            token = service.pending_snapshot()[0].token
            resolved = service.resolve_pending(
                [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
            )
            self.assertTrue(resolved.ok, resolved.error)
            self.assertIsNotNone(ctx.callback)
            ctx.callback(ctx)
            result = await task
            return service, resolved, result, token

        service, resolved, result, token = asyncio.run(scenario())
        self.assertIsNone(result)
        self.assertNotIn(
            ("unix:test-peer", resolved.rule.name),
            service._reserved_rule_names,
        )
        missed = service.get_missed()
        self.assertEqual(len(missed), 1)
        self.assertEqual(missed[0].token, token)
        self.assertEqual(missed[0].reason, "cancelled")

    def test_askrule_sync_early_cancel_after_resolve_releases_reservation(self):
        for callback_return, make_inactive in ((False, False), (True, True)):
            with self.subTest(
                callback_return=callback_return,
                make_inactive=make_inactive,
            ):
                service = GatekeeperService()

                class EarlyResolveContext:
                    def __init__(self):
                        self.active = True
                        self.resolved = None

                    def peer(self):
                        return "unix:test-peer"

                    def is_active(self):
                        return self.active

                    def add_callback(self, _callback):
                        token = service.pending_snapshot()[0].token
                        self.resolved = service.resolve_pending(
                            [token],
                            ACTION_ALLOW,
                            DURATION_ALWAYS,
                            scope=SCOPE_APP,
                        )
                        if make_inactive:
                            self.active = False
                        return callback_return

                conn = make_connection("firefox", "example.com")
                ctx = EarlyResolveContext()
                result = service.AskRule(conn, ctx)
                self.assertIsNone(result)
                self.assertTrue(ctx.resolved.ok, ctx.resolved.error)
                rule_name = ctx.resolved.rule.name
                self.assertNotIn(
                    ("unix:test-peer", rule_name),
                    service._reserved_rule_names,
                )
                self.assertEqual(service._reserved_rule_names, set())
                self.assertEqual(service.pending_count(), 0)
                missed = service.get_missed()
                self.assertEqual(len(missed), 1)
                self.assertEqual(missed[0].token, ctx.resolved.resolved_token_ids[0])
                self.assertEqual(missed[0].reason, "cancelled")

    def test_askrule_async_early_cancel_after_resolve_releases_reservation(self):
        async def scenario():
            service = AsyncGatekeeperService()

            class EarlyResolveAsyncContext:
                def __init__(self):
                    self.active = True
                    self.resolved = None

                def peer(self):
                    return "unix:test-peer"

                def is_active(self):
                    return self.active

                def add_done_callback(self, _callback):
                    token = service.pending_snapshot()[0].token
                    self.resolved = service.resolve_pending(
                        [token],
                        ACTION_ALLOW,
                        DURATION_ALWAYS,
                        scope=SCOPE_APP,
                    )
                    self.active = False

            conn = make_connection("firefox", "example.com")
            ctx = EarlyResolveAsyncContext()
            result = await service.AskRule(conn, ctx)
            return service, ctx, result

        service, ctx, result = asyncio.run(scenario())
        self.assertIsNone(result)
        self.assertTrue(ctx.resolved.ok, ctx.resolved.error)
        token = ctx.resolved.resolved_token_ids[0]
        self.assertNotIn(
            ("unix:test-peer", ctx.resolved.rule.name),
            service._reserved_rule_names,
        )
        self.assertEqual(service._reserved_rule_names, set())
        self.assertEqual(service.pending_count(), 0)
        missed = service.get_missed()
        self.assertEqual(len(missed), 1)
        self.assertEqual(missed[0].token, token)
        self.assertEqual(missed[0].reason, "cancelled")

    def test_ping_payload_only_emits_stats_when_field_present(self):
        server = self.start_server()
        daemon = self.start_daemon()
        mark = self.events.mark()
        daemon.ping(123)
        payload = self.events.wait_for(
            lambda n, p: n == "ping" and p.get("id") == 123,
            timeout=3.0,
            since=mark,
        )
        self.assertNotIn("stats", payload)
        self.assertNotIn("daemon_version", payload)

        mark = self.events.mark()
        request = ui_pb2.PingRequest(
            id=124, stats=ui_pb2.Statistics(daemon_version="1.6.10")
        )
        reply = daemon._require_stub().Ping(request, timeout=5.0)
        self.assertEqual(reply.id, 124)
        payload = self.events.wait_for(
            lambda n, p: n == "ping" and p.get("id") == 124,
            timeout=3.0,
            since=mark,
        )
        self.assertIn("stats", payload)
        self.assertEqual(payload["daemon_version"], "1.6.10")

    def test_restore_rule_accepts_go_style_durations_but_new_decisions_reject(self):
        server = self.start_server()
        daemon = self.start_daemon()
        conn = make_connection("firefox", "example.com")
        for duration in (
            "10m",
            "2h",
            "1h30m",
            "2562047h47m16.854775807s",
        ):
            with self.subTest(duration=duration):
                rule = build_rule(
                    conn,
                    ACTION_ALLOW,
                    DURATION_ALWAYS,
                    scope=SCOPE_APP,
                    existing_names=sorted(rule_names(server)),
                    created=1700002000,
                )
                rule.duration = duration
                rule.description = f"Temporary rule {duration}"
                start = len(daemon.received_notifications)
                add_result = server.service.add_rule(rule)
                self.assertFalse(add_result.ok)
                self.assertIn("Unsupported duration", add_result.error or "")
                edit_result = server.service.edit_rule(rule)
                self.assertFalse(edit_result.ok)
                self.assertIn("Unsupported duration", edit_result.error or "")
                self.assertEqual(len(daemon.received_notifications), start)
                restore = server.service.restore_rule(rule)
                self.assertTrue(restore.ok, restore.error)
                self.assertEqual(restore.rule.duration, duration)
                self.assertEqual(serialize(find_rule(server, rule.name)), serialize(rule))
                self.assertEqual(serialize(daemon.rules[rule.name]), serialize(rule))
        for bad_duration in (
            "10x",
            "5mfoo",
            "-5m",
            "5",
            "",
            "999999999999999999999999h",
            "2562047h47m16.854775808s",
        ):
            with self.subTest(bad_duration=bad_duration):
                rule = build_rule(
                    conn,
                    ACTION_ALLOW,
                    DURATION_ALWAYS,
                    scope=SCOPE_APP,
                    existing_names=sorted(rule_names(server)),
                    created=1700002001,
                )
                rule.duration = bad_duration
                start = len(daemon.received_notifications)
                restore = server.service.restore_rule(rule)
                self.assertFalse(restore.ok)
                self.assertIn("Unsupported duration", restore.error or "")
                self.assertEqual(len(daemon.received_notifications), start)

    def test_go_duration_int64_nanosecond_bounds(self):
        for valid in (
            "0",
            "1ns",
            "0.5ns",
            "1.5h",
            "9223372036854775807ns",
            "2562047h47m16.854775807s",
        ):
            with self.subTest(valid=valid):
                self.assertTrue(is_valid_go_duration(valid))
        for bad in (
            "9223372036854775808ns",
            "2562047h47m16.854775808s",
            "999999999999999999999999h",
            "2562048h",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(is_valid_go_duration(bad))

    def test_mock_daemon_cli_refuses_real_socket_and_invalid_intervals(self):
        for args in (
            ["--socket", "unix:///tmp/osui.sock"],
            ["--socket", "unix:/tmp/osui.sock"],
            ["--socket", "unix:///tmp/../tmp/osui.sock"],
            ["--socket", "unix:///tmp/osui.sock%00junk"],
            ["--socket", "unix:/tmp/osui.sock%00junk"],
            ["--socket", "unix:///tmp/osui.sock%2500junk"],
            ["--socket", "unix:///tmp/osui.sock%0A"],
            ["--socket", "unix:///tmp/osui%FF.sock"],
        ):
            with self.subTest(args=args):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = run_cli(args)
                self.assertEqual(rc, 2)
                self.assertIn("refusing", stderr.getvalue().lower())
        for flag, value in (
            ("--ping-every", "nan"),
            ("--ping-every", "-1"),
            ("--ping-every", "inf"),
            ("--ask-every", "nan"),
            ("--ask-every", "-0.5"),
            ("--ask-every", "Infinity"),
        ):
            with self.subTest(flag=flag, value=value):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = run_cli(
                        ["--socket", self.socket_uri, flag, value]
                    )
                self.assertEqual(rc, 2)
                self.assertIn("finite", stderr.getvalue().lower())

    def test_resolve_pending_rejects_malformed_tokens_and_duplicate_groups(self):
        service = GatekeeperService()
        for malformed in (["abc"], [None], [{}], None, 123):
            with self.subTest(malformed=malformed):
                result = service.resolve_pending(
                    malformed,
                    ACTION_ALLOW,
                    DURATION_ONCE,
                    scope=SCOPE_APP,
                    ignore_stale=True,
                )
                self.assertFalse(result.ok)
                self.assertIn("Invalid pending token", result.error or "")

        class Context:
            def peer(self):
                return "unix:test-peer"

            def is_active(self):
                return True

            def add_callback(self, _callback):
                return True

        conn = make_connection("firefox", "example.com")
        first = service._ask_register(conn, Context())
        second = service._ask_register(conn, Context())
        self.assertIsNotNone(first)
        self.assertIsNotNone(second)
        # Both tokens belong to the same pending group, so supplying them as
        # separate groups is a duplicate group request and must be rejected.
        duplicate = service.resolve_pending_groups(
            [[first[0]], [second[0]]],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertFalse(duplicate.ok)
        self.assertIn("Duplicate pending group", duplicate.error or "")
        self.assertEqual(service.pending_count(), 2)

        other = service._ask_register(
            make_connection("firefox", "example.org"), Context()
        )
        mixed = service.resolve_pending_groups(
            [[first[0], other[0]]],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertFalse(mixed.ok)
        self.assertIn("different pending groups", mixed.error or "")
        self.assertEqual(service.pending_count(), 3)

    def test_cancelled_decided_ask_releases_reserved_name_once(self):
        service = GatekeeperService()

        class Context:
            def peer(self):
                return "unix:test-peer"

            def is_active(self):
                return True

            def add_callback(self, _callback):
                return True

        conn = make_connection("firefox", "example.com")
        token, entry, peer, connection, group_key = service._ask_register(
            conn, Context()
        )
        resolved = service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(resolved.ok, resolved.error)
        rule_name = resolved.rule.name
        self.assertIn((peer, rule_name), service._reserved_rule_names)
        # Simulate the async AskRule cancellation path firing after
        # resolve_pending set the decision but before _ask_finalize ran.
        service._record_missed_cancelled(
            entry, token, peer, connection, group_key, rule_name
        )
        service._record_missed_cancelled(
            entry, token, peer, connection, group_key, rule_name
        )
        self.assertNotIn((peer, rule_name), service._reserved_rule_names)
        missed = service.get_missed()
        self.assertEqual(len(missed), 1)
        self.assertEqual(missed[0].token, token)
        self.assertEqual(missed[0].reason, "cancelled")

    def test_many_pending_prompts_do_not_starve_ping_notifications_or_new_asks(self):
        server = self.start_server()
        daemon = self.start_daemon()
        futures = []
        for i in range(80):
            conn = make_connection(
                "firefox",
                f"10.0.{i // 200}.{i % 200 + 1}",
                process_id=5000 + i,
            )
            futures.append(daemon.send_askrule(conn))
        wait_until(
            lambda: server.service.pending_count() == 80,
            timeout=15.0,
            label="80 pending AskRule requests",
        )

        started = time.monotonic()
        reply = daemon.ping(0x5151)
        self.assertEqual(reply.id, 0x5151)
        self.assertLess(time.monotonic() - started, 2.0)

        started = time.monotonic()
        added = server.service.add_rule(
            make_basic_rule("responsive-rule", path="/usr/bin/curl")
        )
        self.assertTrue(added.ok, added.error)
        self.assertLess(time.monotonic() - started, 2.0)

        extra = daemon.send_askrule(
            make_connection("curl", "example.org", process_id=6000)
        )
        wait_until(
            lambda: server.service.pending_count() == 81,
            timeout=5.0,
            label="new AskRule while 80 prompts are pending",
        )

        for future in futures + [extra]:
            try:
                future.cancel()
            except Exception:
                pass
        wait_until(
            lambda: server.service.pending_count() == 0,
            timeout=10.0,
            label="cancelled burst cleaned up",
        )

    def test_askrule_cancellation_by_cancel_and_channel_close(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial = rule_bytes_map(server)
        initial_mock = mock_rule_bytes_map(daemon)
        mark = self.events.mark()

        conn_a = make_connection("firefox", "example.com", process_id=3001)
        future_a = daemon.send_askrule(conn_a)
        wait_until(
            lambda: server.service.pending_count() == 1,
            timeout=5.0,
            label="pending ask prompt to cancel",
        )
        token_a = server.service.pending_snapshot()[0].token
        self.assertTrue(future_a.cancel())
        wait_until(
            lambda: server.service.pending_count() == 0,
            timeout=5.0,
            label="pending prompt removed after RPC cancel",
        )
        missed = server.service.get_missed()
        self.assertEqual(len(missed), 1)
        self.assertEqual(missed[0].token, token_a)
        self.assertEqual(serialize(missed[0].connection), serialize(conn_a))
        self.assertEqual(missed[0].reason, "cancelled")
        self.assertGreater(missed[0].missed_at, 0)
        removed = self.events.wait_for(
            lambda n, p: n == "pending_removed" and p.get("token") == token_a,
            timeout=3.0,
            since=mark,
        )
        self.assertEqual(removed["reason"], "cancelled")
        self.assertTrue(removed["missed"])
        missed_payload = self.events.wait_for(
            lambda n, _p: n == "missed_changed", timeout=3.0, since=mark
        )
        self.assertEqual(len(missed_payload), 1)
        self.assertEqual(serialize(missed_payload[0]), serialize(conn_a))
        with self.assertRaises(Exception):
            future_a.result(timeout=1.0)
        self.assertTrue(future_a.done())
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="cancelled ask callback complete",
        )
        self.assertEqual(rule_bytes_map(server), initial)
        self.assertEqual(mock_rule_bytes_map(daemon), initial_mock)
        self.assertEqual(len(daemon.received_notifications), 0)
        self.assertNotIn("rules_changed", self.events.names(since=mark))

        # Server stayed healthy: another AskRule resolves normally.
        conn_b = make_connection("chromium", "example.org", process_id=3002)
        future_b = daemon.send_askrule(conn_b)
        wait_until(
            lambda: server.service.pending_count() == 1,
            timeout=5.0,
            label="subsequent ask prompt",
        )
        token_b = server.service.pending_snapshot()[0].token
        result_b = server.service.resolve_pending(
            [token_b], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(result_b.ok, result_b.error)
        received_b = future_b.result(timeout=5.0)
        self.assertEqual(serialize(received_b), serialize(result_b.rule))
        self.assertIn(result_b.rule.name, rule_names(server))
        self.assertEqual(len(server.service.get_missed()), 1)
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="subsequent ask callback complete",
        )

        # Closing a client channel cancels its pending AskRule as well.
        before_raw = rule_bytes_map(server)
        before_raw_mock = mock_rule_bytes_map(daemon)
        raw_channel = grpc.insecure_channel(self.socket_uri)
        self.addCleanup(raw_channel.close)
        raw_stub = ui_pb2_grpc.UIStub(raw_channel)
        conn_c = make_connection("firefox", "1.2.3.4", process_id=3003)
        raw_future = raw_stub.AskRule.future(conn_c, timeout=None)
        wait_until(
            lambda: server.service.pending_count() == 1,
            timeout=5.0,
            label="pending ask from raw channel",
        )
        token_c = server.service.pending_snapshot()[0].token
        raw_channel.close()
        wait_until(
            lambda: server.service.pending_count() == 0,
            timeout=5.0,
            label="pending ask removed after channel close",
        )
        missed = server.service.get_missed()
        self.assertEqual(len(missed), 2)
        entry_c = next((m for m in missed if m.token == token_c), None)
        self.assertIsNotNone(entry_c)
        self.assertEqual(serialize(entry_c.connection), serialize(conn_c))
        self.assertEqual(entry_c.reason, "cancelled")
        self.assertEqual(rule_bytes_map(server), before_raw)
        self.assertEqual(mock_rule_bytes_map(daemon), before_raw_mock)
        self.assertEqual(len(daemon.received_notifications), 0)

        # The server still serves requests after cancellations.
        self.assertEqual(daemon.ping(12345).id, 12345)

    def test_stream_disconnect_fails_waiters_and_reconnect_resyncs(self):
        server = self.start_server()
        daemon = self.start_daemon()
        initial_names = rule_names(server)
        conn = make_connection("firefox", "example.com")
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=sorted(initial_names),
            created=1700000600,
        )

        daemon.set_auto_reply(False)
        start = len(daemon.received_notifications)
        future = call_in_thread(lambda: server.service.add_rule(rule))
        notif = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule.name for r in n.rules),
            timeout=5.0,
            start=start,
        )
        self.assertFalse(future.done())

        mark = self.events.mark()
        daemon.disconnect_notifications()
        offline = self.events.wait_for(
            lambda n, _p: n == "node_offline", timeout=5.0, since=mark
        )
        self.assertFalse(offline["online"])
        result = future.result(timeout=5.0)
        self.assertFalse(result.ok)
        self.assertIn("disconnected", (result.error or "").lower())
        wait_until(
            lambda: not server.service.node_snapshots()[0]["online"],
            timeout=3.0,
            label="node marked offline",
        )
        status = server.service.primary_status()
        self.assertFalse(status["connected"])
        self.assertFalse(status["protected"])
        self.assertFalse(daemon.notifications_open)
        self.assertNotIn(rule.name, rule_names(server))
        self.assertNotIn(rule.name, daemon.rules)
        self.assertNotIn("rules_changed", self.events.names(since=mark))

        # Change daemon-side rules while offline; reconnect must resync them.
        marker = build_rule(
            make_connection("curl", "example.net"),
            ACTION_ALLOW,
            DURATION_UNTIL_RESTART,
            scope=SCOPE_APP,
            existing_names=sorted(daemon.rules),
            created=1700000700,
        )
        daemon.rules[marker.name] = clone(marker)
        daemon.rules.pop("deny-krunner", None)
        expected_mock = mock_rule_bytes_map(daemon)
        expected_names = set(expected_mock)

        mark = self.events.mark()
        daemon.reconnect()
        self.events.wait_for(
            lambda n, _p: n == "node_subscribed", timeout=5.0, since=mark
        )
        self.events.wait_for(
            lambda n, _p: n == "node_online", timeout=5.0, since=mark
        )
        resynced = rule_bytes_map(server)
        self.assertEqual(set(resynced), expected_names)
        self.assertEqual(resynced, expected_mock)
        self.assertNotIn("deny-krunner", resynced)
        node = server.service.node_snapshots()[0]
        self.assertTrue(node["online"])
        self.assertTrue(node["subscribed"])
        self.assertTrue(node["firewall_running"])
        self.assertEqual(node["rules_count"], len(expected_names))
        self.assertTrue(server.service.is_protected())
        self.assertTrue(daemon.notifications_open)
        # MockDaemon.reconnect verified the Subscribe payload was unchanged.
        self.assertEqual(
            serialize(daemon.last_subscribe_reply),
            serialize(daemon.last_subscribed_request),
        )

        # The reconnected Notifications stream accepts and replies normally.
        daemon.set_auto_reply(True)
        conn2 = make_connection("curl", "example.com")
        rule2 = build_rule(
            conn2,
            ACTION_ALLOW,
            DURATION_UNTIL_RESTART,
            scope=SCOPE_APP,
            existing_names=sorted(expected_names),
            created=1700000800,
        )
        start = len(daemon.received_notifications)
        result2 = server.service.add_rule(rule2)
        self.assertTrue(result2.ok, result2.error)
        self.assertIn(rule2.name, rule_names(server))
        self.assertEqual(
            serialize(daemon.rules[rule2.name]), serialize(rule2)
        )
        notif2 = daemon.wait_for_notification(
            lambda n: n.type == ui_pb2.CHANGE_RULE
            and any(r.name == rule2.name for r in n.rules),
            timeout=3.0,
            start=start,
        )
        self.assertEqual(serialize(notif2.rules[0]), serialize(rule2))
        self.assertEqual(daemon.ping(555).id, 555)

    def test_no_timer_or_timed_duration_in_daemon_server_path(self):
        source_path = _ROOT / "gatekeeper" / "daemon_server.py"
        source = source_path.read_text(encoding="utf-8")
        tree = ast.parse(source)

        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, {"Timer", "sleep"})
            if isinstance(node, ast.Name):
                self.assertNotIn(node.id, {"Timer", "sleep"})
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn(node.value, DURATION_TIMED)

        for literal in DURATION_TIMED:
            self.assertNotIn(literal, source)

        service_class = next(
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == "GatekeeperService"
        )
        ask_func = next(
            n
            for n in service_class.body
            if isinstance(n, ast.FunctionDef) and n.name == "AskRule"
        )
        wait_calls = []
        for node in ast.walk(ask_func):
            if isinstance(node, ast.Call):
                for keyword in node.keywords:
                    self.assertNotEqual(keyword.arg, "timeout")
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "wait"
                ):
                    wait_calls.append(node)
        self.assertEqual(len(wait_calls), 1)
        self.assertEqual(wait_calls[0].args, [])
        self.assertEqual(wait_calls[0].keywords, [])
        ask_source = ast.get_source_segment(source, ask_func) or ""
        self.assertIn("event.wait()", ask_source)
        self.assertNotIn("wait(timeout", ask_source)
        self.assertNotIn("sleep", ask_source)

        resolve_func = next(
            n
            for n in service_class.body
            if isinstance(n, ast.FunctionDef) and n.name == "resolve_pending"
        )
        for node in ast.walk(resolve_func):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {"wait", "sleep"})
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, {"Timer", "sleep"})

        # Service-side timed-duration rejection sends no notification and
        # leaves rules untouched.
        server = self.start_server()
        daemon = self.start_daemon()
        initial = rule_bytes_map(server)
        conn = make_connection("firefox", "example.com")
        timed_rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            existing_names=sorted(initial),
            created=1700000900,
        )
        timed_rule.duration = "5m"
        start = len(daemon.received_notifications)
        result = server.service.add_rule(timed_rule)
        self.assertFalse(result.ok)
        self.assertIn("Unsupported duration", result.error or "")
        self.assertEqual(len(daemon.received_notifications), start)
        self.assertEqual(rule_bytes_map(server), initial)
        result_edit = server.service.edit_rule(timed_rule)
        self.assertFalse(result_edit.ok)
        self.assertEqual(len(daemon.received_notifications), start)
        self.assertEqual(rule_bytes_map(server), initial)

    def test_event_sink_receives_lifecycle_events(self):
        server = self.start_server()
        daemon = self.start_daemon()

        subscribed = self.events.payloads("node_subscribed")
        self.assertTrue(subscribed)
        self.assertEqual(subscribed[0]["name"], "opensnitchd")
        self.assertEqual(subscribed[0]["version"], "1.6.9")
        self.assertTrue(subscribed[0]["firewall_running"])
        self.assertEqual(subscribed[0]["rules_count"], 2)
        online = self.events.payloads("node_online")
        self.assertTrue(online)
        self.assertTrue(online[0]["online"])

        mark = self.events.mark()
        conn = make_connection("firefox", "example.com")
        future = daemon.send_askrule(conn)
        wait_until(
            lambda: server.service.pending_count() == 1,
            timeout=5.0,
            label="pending ask for event sink",
        )
        token = server.service.pending_snapshot()[0].token
        added = self.events.wait_for(
            lambda n, p: n == "pending_added" and getattr(p, "token", None) == token,
            timeout=3.0,
            since=mark,
        )
        self.assertEqual(serialize(added.connection), serialize(conn))

        result = server.service.resolve_pending(
            [token], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(result.ok, result.error)
        received = future.result(timeout=5.0)
        self.assertEqual(serialize(received), serialize(result.rule))
        removed = self.events.wait_for(
            lambda n, p: n == "pending_removed" and p.get("token") == token,
            timeout=3.0,
            since=mark,
        )
        self.assertEqual(removed["reason"], "decided")
        self.assertFalse(removed["missed"])
        self.events.wait_for(
            lambda n, p: n == "rules_changed"
            and any(r.name == result.rule.name for r in p.get("rules", [])),
            timeout=3.0,
            since=mark,
        )
        wait_until(
            lambda: daemon.active_ask_count() == 0,
            timeout=5.0,
            label="event sink ask callback complete",
        )

        alert = make_alert("event sink alert", alert_id=7, connection=conn)
        response = daemon.post_alert(alert)
        self.assertEqual(response.id, 0)
        alert_payload = self.events.wait_for(
            lambda n, _p: n == "alert", timeout=3.0, since=mark
        )
        self.assertEqual(serialize(alert_payload["alert"]), serialize(alert))

        mark2 = self.events.mark()
        daemon.disconnect_notifications()
        offline = self.events.wait_for(
            lambda n, _p: n == "node_offline", timeout=5.0, since=mark2
        )
        self.assertFalse(offline["online"])

        all_names = self.events.names()
        for expected in (
            "node_subscribed",
            "node_online",
            "pending_added",
            "pending_removed",
            "rules_changed",
            "alert",
            "node_offline",
        ):
            self.assertIn(expected, all_names)


class SocketSetupTests(GatekeeperTestBase):
    def test_socket_owner_mode_0640_and_umask_restored(self):
        old_umask = os.umask(0o077)
        try:
            server = GatekeeperServer(socket_uri=self.socket_uri)
            self._servers.append(server)
            server.start()
            probe = os.umask(0o022)
            os.umask(probe)
            self.assertEqual(probe, 0o077)
        finally:
            os.umask(old_umask)

        st = os.lstat(self.socket_path)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual(st.st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)

        channel = grpc.insecure_channel(self.socket_uri)
        self.addCleanup(channel.close)
        reply = ui_pb2_grpc.UIStub(channel).Ping(
            ui_pb2.PingRequest(id=7), timeout=3.0
        )
        self.assertEqual(reply.id, 7)

    def test_stale_socket_removed_and_rebound(self):
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        raw.bind(self.socket_path)
        raw.close()
        self.assertTrue(os.path.exists(self.socket_path))
        self.assertTrue(stat.S_ISSOCK(os.lstat(self.socket_path).st_mode))

        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.5)
        with self.assertRaises(OSError):
            probe.connect(self.socket_path)
        probe.close()

        server = GatekeeperServer(socket_uri=self.socket_uri)
        self._servers.append(server)
        server.start()
        st = os.lstat(self.socket_path)
        self.assertTrue(stat.S_ISSOCK(st.st_mode))
        self.assertEqual(st.st_uid, os.getuid())
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)

        channel = grpc.insecure_channel(self.socket_uri)
        self.addCleanup(channel.close)
        reply = ui_pb2_grpc.UIStub(channel).Ping(
            ui_pb2.PingRequest(id=9), timeout=3.0
        )
        self.assertEqual(reply.id, 9)

    def test_active_listener_raises_already_running_and_is_not_deleted(self):
        raw = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        raw.bind(self.socket_path)
        raw.listen(5)
        self.addCleanup(raw.close)
        st_before = os.lstat(self.socket_path)

        server = GatekeeperServer(socket_uri=self.socket_uri)
        with self.assertRaises(AlreadyRunningError):
            server.start()
        self.assertFalse(server._started)
        st_after = os.lstat(self.socket_path)
        self.assertEqual((st_after.st_dev, st_after.st_ino), (st_before.st_dev, st_before.st_ino))
        self.assertTrue(stat.S_ISSOCK(st_after.st_mode))
        # The original listener is still usable.
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(2.0)
        probe.connect(self.socket_path)
        probe.close()

    def test_existing_regular_file_preserved(self):
        with open(self.socket_path, "w", encoding="utf-8") as handle:
            handle.write("important user data")
        st_before = os.lstat(self.socket_path)
        server = GatekeeperServer(socket_uri=self.socket_uri)
        with self.assertRaises(SocketSetupError) as ctx:
            server.start()
        self.assertNotIsInstance(ctx.exception, AlreadyRunningError)
        self.assertFalse(server._started)
        self.assertTrue(os.path.exists(self.socket_path))
        with open(self.socket_path, "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "important user data")
        st_after = os.lstat(self.socket_path)
        self.assertEqual((st_after.st_dev, st_after.st_ino), (st_before.st_dev, st_before.st_ino))

    def test_second_server_same_socket_and_stop_releases_socket_and_lock(self):
        server1 = self.start_server()
        channel1 = grpc.insecure_channel(self.socket_uri)
        self.addCleanup(channel1.close)
        stub1 = ui_pb2_grpc.UIStub(channel1)
        self.assertEqual(stub1.Ping(ui_pb2.PingRequest(id=1), timeout=3).id, 1)

        server2 = GatekeeperServer(socket_uri=self.socket_uri)
        with self.assertRaises(AlreadyRunningError):
            server2.start()
        self.assertFalse(server2._started)
        self.assertEqual(stub1.Ping(ui_pb2.PingRequest(id=2), timeout=3).id, 2)

        server1.stop()
        self.assertFalse(os.path.exists(self.socket_path))

        server3 = GatekeeperServer(socket_uri=self.socket_uri)
        self._servers.append(server3)
        server3.start()
        channel3 = grpc.insecure_channel(self.socket_uri)
        self.addCleanup(channel3.close)
        stub3 = ui_pb2_grpc.UIStub(channel3)
        self.assertEqual(stub3.Ping(ui_pb2.PingRequest(id=3), timeout=3).id, 3)
        server3.stop()
        self.assertFalse(os.path.exists(self.socket_path))

    def test_missing_socket_parent_fails_cleanly_and_releases_lock(self):
        missing_parent = os.path.join(self.tmpdir, "does-not-exist")
        uri = f"unix://{missing_parent}/osui.sock"
        server = GatekeeperServer(socket_uri=uri)
        with self.assertRaises(SocketSetupError) as ctx:
            server.start()
        self.assertNotIsInstance(ctx.exception, AlreadyRunningError)
        self.assertFalse(server._started)
        self.assertFalse(os.path.exists(missing_parent))
        server2 = GatekeeperServer(socket_uri=uri)
        with self.assertRaises(SocketSetupError) as ctx2:
            server2.start()
        self.assertNotIsInstance(ctx2.exception, AlreadyRunningError)
        self.assertFalse(server2._started)

    def test_socket_uri_rejects_nul_and_overlong_paths(self):
        max_path = "/" + "a" * 106
        self.assertEqual(len(max_path.encode()), 107)
        self.assertEqual(
            socket_path_from_uri("unix://" + max_path), max_path
        )
        utf8_max = "/" + "é" * 53
        self.assertEqual(len(utf8_max.encode()), 107)
        self.assertEqual(socket_path_from_uri("unix://" + utf8_max), utf8_max)
        for bad in (
            "unix:///" + "a" * 107,
            "unix:///" + "é" * 54,
            "unix:///tmp/bad\x00sock",
        ):
            with self.subTest(uri=repr(bad)):
                with self.assertRaises(SocketSetupError):
                    socket_path_from_uri(bad)

    def test_socket_uri_validation(self):
        self.assertEqual(socket_path_from_uri("unix:///tmp/x.sock"), "/tmp/x.sock")
        self.assertEqual(socket_uri_from_path("/tmp/x.sock"), "unix:///tmp/x.sock")
        for bad in (
            "tcp://127.0.0.1:1234",
            "unix://relative.sock",
            "unix://",
            "",
        ):
            with self.subTest(uri=bad):
                with self.assertRaises(SocketSetupError):
                    socket_path_from_uri(bad)


def future_done_for_rule(daemon, rule_name: str) -> bool:
    # No synchronous notification callback completed a rule; this simply
    # checks the mock daemon did not magically apply an un-replied mutation.
    return rule_name in daemon.rules


if __name__ == "__main__":
    unittest.main()
