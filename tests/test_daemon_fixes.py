"""Regression tests for regex safety, PSL fallback, protocol and daemon fixes."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gatekeeper import rules as rules_mod
from gatekeeper.daemon_server import (
    GatekeeperServer,
    GatekeeperService,
    OperationResult,
    _NodeState,
)
from gatekeeper.proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    clone,
    ui_pb2,
)
from gatekeeper.rules import (
    SCOPE_APP,
    SCOPE_DOMAIN,
    SCOPE_ENDPOINT,
    build_rule,
    connection_fields,
    flatten_operators,
    is_remote_access_identifier,
    regexp_domain_pattern,
    rule_matches_fields,
)
from tools.mock_daemon import REAL_OSUI_SOCKET_PATH, MockDaemon, make_connection, run_cli


def firefox_connection(**overrides):
    values = dict(
        protocol="tcp",
        src_ip="192.168.1.10",
        src_port=51000,
        dst_ip="93.184.216.34",
        dst_host="www.example.com.",
        dst_port=443,
        user_id=1000,
        process_id=4242,
        process_path="/usr/lib/firefox/firefox",
        process_cwd="/home/user",
        process_args=["/usr/lib/firefox/firefox", "--new-instance"],
    )
    values.update(overrides)
    return ui_pb2.Connection(**values)


class _Context:
    def __init__(self, peer="unix:test-peer"):
        self._peer = peer

    def peer(self):
        return self._peer

    def is_active(self):
        return True

    def add_callback(self, _callback):
        return True


def _simple_rule(name, path="/usr/lib/firefox/firefox"):
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        action=ACTION_ALLOW,
        duration=DURATION_ALWAYS,
    )
    rule.operator.type = RULE_TYPE_SIMPLE
    rule.operator.operand = OPERAND_PROCESS_PATH
    rule.operator.data = path
    return rule


class RegexSafetyTests(unittest.TestCase):
    def test_comment_and_verbose_bypasses_rejected_and_search_fast(self):
        bypass_patterns = (
            r"^(a+(?#[))+b$",
            r"^(a+(?# comment [ )){1,}b$",
            "(?x)^ ( a+ )+ # [",
            "(?x)^(a+)+$ # [",
            "(?x)^ ( a + ) + $",
            r"^(?x:(a+)+)$",
            r"^(a+|a+)+$",
            r"^(?:(a+)+)$",
        )
        for pattern in bypass_patterns:
            with self.subTest(pattern=pattern):
                self.assertFalse(rules_mod._regex_pattern_safe(pattern))
                started = time.monotonic()
                self.assertIs(
                    rules_mod._regex_search(pattern, "a" * 400 + "!"), False
                )
                self.assertLess(time.monotonic() - started, 0.2)

    def test_catastrophic_and_repeated_optional_patterns_rejected_fast(self):
        dangerous = (
            r"^.*a.*a.*a.*a.*b$",
            r"^a*a*a*a*a*a*b$",
            r"^(a+)+$",
            r"^(a+){2,}$",
            r"^(a|aa)+$",
            r"^(a|aa){1,}$",
            r"^(a|a?)+$",
            r"^(a?)+$",
            r"^(a?){30}b$",
            r"^(a?){100}b$",
            r"^(?:a{0,1000}){4}b$",
            r"^a{0,1000}a{0,1000}b$",
            r"^" + "a?" * 12 + "$",
            r"^(a?)(b?)(c?)(d?)(e?)$",
            r"^\w+\w+$",
            r"^.*.*$",
        )
        for pattern in dangerous:
            with self.subTest(pattern=pattern[:50]):
                self.assertFalse(rules_mod._regex_pattern_safe(pattern))
                rule = ui_pb2.Rule(
                    name="bad",
                    enabled=True,
                    action=ACTION_ALLOW,
                    duration=DURATION_ALWAYS,
                )
                rule.operator.type = RULE_TYPE_REGEXP
                rule.operator.operand = OPERAND_PROCESS_PATH
                rule.operator.data = pattern
                started = time.monotonic()
                self.assertIs(
                    rule_matches_fields(rule, {"process_path": "a" * 400 + "!"}),
                    False,
                )
                self.assertLess(time.monotonic() - started, 0.2)

    def test_common_and_generated_patterns_allowed_and_match(self):
        safe_patterns = (
            r"^\w+\.\w+$",
            r"^/usr/.*/bin/.*$",
            r"^/proc/[0-9]+/.*",
            r"^/home/[^/]+/\.cache/.*$",
            regexp_domain_pattern("example.com"),
            r"^(.*\.)?example\.com$",
            r"^https?://(www\.)?example\.com$",
            r"^https?://([^/]+\.)?example\.com(?:/.*)?$",
            r"^\d+(\.\d+){3}$",
            r"^/usr/(bin|lib)/(firefox|thunderbird)$",
        )
        for pattern in safe_patterns:
            with self.subTest(pattern=pattern):
                self.assertTrue(rules_mod._regex_pattern_safe(pattern))

        from gatekeeper.services import (
            LINUX_SERVICES,
            MAJOR_SERVICES,
            service_domain_pattern,
            service_port_pattern,
        )

        for service in MAJOR_SERVICES:
            pattern = service_domain_pattern(service)
            self.assertTrue(
                rules_mod._regex_pattern_safe(pattern),
                f"generated service pattern rejected: {pattern}",
            )
        for service in LINUX_SERVICES[:3]:
            pattern = service_port_pattern(service)
            self.assertTrue(
                rules_mod._regex_pattern_safe(pattern),
                f"generated port pattern rejected: {pattern}",
            )

        started = time.monotonic()
        self.assertTrue(rules_mod._regex_search(r"^\w+\.\w+$", "example.com"))
        self.assertTrue(rules_mod._regex_search(r"^/usr/.*/bin/.*$", "/usr/local/bin/tool"))
        self.assertTrue(
            rules_mod._regex_search(r"^/proc/[0-9]+/.*", "/proc/1234/fd/3")
        )
        self.assertTrue(
            rules_mod._regex_search(
                r"^/home/[^/]+/\.cache/.*$", "/home/alice/.cache/app/data"
            )
        )
        self.assertLess(time.monotonic() - started, 0.2)

    def test_malformed_comments_brackets_and_overflow_fail_closed(self):
        for pattern in (
            "[",
            "[a-",
            "(?# unterminated",
            "(",
            "a{99999999999999999999}",
        ):
            with self.subTest(pattern=pattern):
                self.assertFalse(rules_mod._regex_pattern_safe(pattern))
                self.assertIs(rules_mod._regex_search(pattern, "a" * 50), False)


class PublicSuffixFallbackTests(unittest.TestCase):
    def _patch_no_psl(self, stack):
        stack.enter_context(mock.patch.object(rules_mod, "_psl_loaded", True))
        stack.enter_context(mock.patch.object(rules_mod, "_psl_exact", frozenset()))
        stack.enter_context(
            mock.patch.object(rules_mod, "_psl_wildcard", frozenset())
        )
        stack.enter_context(
            mock.patch.object(rules_mod, "_psl_exception", frozenset())
        )
        stack.enter_context(
            mock.patch.object(
                rules_mod, "_registrable_from_psl_file", return_value=None
            )
        )
        stack.enter_context(
            mock.patch.object(rules_mod, "_registrable_from_libpsl", return_value=None)
        )
        stack.enter_context(
            mock.patch.object(rules_mod, "_libpsl_public_suffix", return_value=None)
        )

    def test_no_psl_fallback_scopes_uncertain_suffix_hosts_to_exact_host(self):
        fields_base = {
            "process_path": "/usr/lib/firefox/firefox",
            "process_command": "/usr/lib/firefox/firefox",
        }
        uncertain_hosts = (
            "asso.fr",
            "re.kr",
            "example.fr",
            "example.jp",
            "foo.avocat.fr",
            "foo.art.br",
            "foo.blog.br",
        )
        with contextlib.ExitStack() as stack:
            self._patch_no_psl(stack)
            for host in uncertain_hosts:
                with self.subTest(host=host):
                    domain, confident = rules_mod._base_domain_with_confidence(host)
                    self.assertEqual(domain, host)
                    self.assertFalse(confident)
                    self.assertEqual(rules_mod.base_domain(host), host)
                    rule = build_rule(
                        firefox_connection(dst_host=host),
                        ACTION_ALLOW,
                        DURATION_ALWAYS,
                        scope=SCOPE_DOMAIN,
                    )
                    host_ops = [
                        op
                        for op in flatten_operators(rule.operator)
                        if op.operand == OPERAND_DEST_HOST
                    ]
                    self.assertEqual(len(host_ops), 1)
                    self.assertEqual(host_ops[0].type, RULE_TYPE_SIMPLE)
                    self.assertEqual(host_ops[0].data, host)
                    self.assertIs(
                        rule_matches_fields(
                            rule, {**fields_base, "dst_host": host}
                        ),
                        True,
                    )
                    for other in ("other." + host, "bar." + host.split(".", 1)[1]):
                        self.assertIs(
                            rule_matches_fields(
                                rule, {**fields_base, "dst_host": other}
                            ),
                            False,
                        )

            normal_hosts = (
                ("example.com", "example.com"),
                ("www.example.com", "example.com"),
                ("example.co.uk", "example.co.uk"),
                ("www.example.co.uk", "example.co.uk"),
                ("example.de", "example.de"),
                ("www.example.de", "example.de"),
                ("foo.bar.co.uk", "bar.co.uk"),
            )
            for host, expected in normal_hosts:
                with self.subTest(host=host):
                    self.assertEqual(rules_mod.base_domain(host), expected)
                    self.assertEqual(
                        rules_mod._base_domain_with_confidence(host),
                        (expected, True),
                    )

            for host, expected in (
                ("www.example.com", "example.com"),
                ("api.example.co.uk", "example.co.uk"),
                ("www.example.de", "example.de"),
            ):
                with self.subTest(rule_host=host):
                    rule = build_rule(
                        firefox_connection(dst_host=host),
                        ACTION_ALLOW,
                        DURATION_ALWAYS,
                        scope=SCOPE_DOMAIN,
                    )
                    host_ops = [
                        op
                        for op in flatten_operators(rule.operator)
                        if op.operand == OPERAND_DEST_HOST
                    ]
                    self.assertEqual(len(host_ops), 1)
                    self.assertEqual(host_ops[0].type, RULE_TYPE_REGEXP)
                    self.assertEqual(
                        host_ops[0].data, regexp_domain_pattern(expected)
                    )
                    self.assertIs(
                        rule_matches_fields(
                            rule,
                            {**fields_base, "dst_host": "deep." + expected},
                        ),
                        True,
                    )
                    self.assertIs(
                        rule_matches_fields(
                            rule,
                            {**fields_base, "dst_host": "bad" + expected},
                        ),
                        False,
                    )

    def test_libpsl_behavior_kept_when_available(self):
        if rules_mod._libpsl_public_suffix("foo.asso.fr") is None:
            self.skipTest("libpsl is not available on this system")
        self.assertEqual(
            rules_mod.base_domain("www.foo.asso.fr"), "foo.asso.fr"
        )
        rule = build_rule(
            firefox_connection(dst_host="www.foo.asso.fr"),
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_DOMAIN,
        )
        host_ops = [
            op
            for op in flatten_operators(rule.operator)
            if op.operand == OPERAND_DEST_HOST
        ]
        self.assertEqual(host_ops[0].type, RULE_TYPE_REGEXP)
        self.assertEqual(
            host_ops[0].data, regexp_domain_pattern("foo.asso.fr")
        )


    def test_bare_cctld_uses_libpsl_confidence_when_available(self):
        if rules_mod._libpsl_public_suffix("example.fr") is None:
            self.skipTest("libpsl is not available on this system")
        fields_base = {
            "process_path": "/usr/lib/firefox/firefox",
            "process_command": "/usr/lib/firefox/firefox",
        }
        for host in ("example.fr", "example.jp"):
            with self.subTest(host=host):
                self.assertEqual(
                    rules_mod._base_domain_with_confidence(host),
                    (host, True),
                )
                rule = build_rule(
                    firefox_connection(dst_host=host),
                    ACTION_ALLOW,
                    DURATION_ALWAYS,
                    scope=SCOPE_DOMAIN,
                )
                host_ops = [
                    op
                    for op in flatten_operators(rule.operator)
                    if op.operand == OPERAND_DEST_HOST
                ]
                self.assertEqual(len(host_ops), 1)
                self.assertEqual(host_ops[0].type, RULE_TYPE_REGEXP)
                self.assertEqual(
                    host_ops[0].data, regexp_domain_pattern(host)
                )
                for matching in (host, "api." + host):
                    self.assertIs(
                        rule_matches_fields(
                            rule, {**fields_base, "dst_host": matching}
                        ),
                        True,
                    )
                self.assertIs(
                    rule_matches_fields(
                        rule, {**fields_base, "dst_host": "bad" + host}
                    ),
                    False,
                )
        for host in ("asso.fr", "re.kr"):
            if rules_mod._libpsl_public_suffix(host):
                with self.subTest(public_suffix=host):
                    self.assertEqual(
                        rules_mod._base_domain_with_confidence(host),
                        (host, False),
                    )


class IPv4MappedEndpointTests(unittest.TestCase):
    def test_mapped_ipv6_rule_matches_real_connection_fields(self):
        for raw_ip in ("::ffff:93.184.216.34", "[::ffff:5db8:d822]"):
            for raw_proto, expected in (("tcp", "tcp"), ("udp", "udp")):
                with self.subTest(raw_ip=raw_ip, proto=raw_proto):
                    conn = firefox_connection(
                        dst_ip=raw_ip,
                        dst_host="",
                        dst_port=443,
                        protocol=raw_proto,
                    )
                    fields = connection_fields(conn)
                    self.assertEqual(fields["protocol"], expected)
                    rule = build_rule(
                        conn,
                        ACTION_DENY,
                        DURATION_ALWAYS,
                        scope=SCOPE_ENDPOINT,
                    )
                    ops = {
                        op.operand: op.data
                        for op in flatten_operators(rule.operator)
                    }
                    self.assertEqual(ops[OPERAND_DEST_IP], "93.184.216.34")
                    self.assertEqual(ops[OPERAND_PROTOCOL], expected)
                    self.assertIs(rule_matches_fields(rule, fields), True)

                    live = SimpleNamespace(
                        proto=raw_proto,
                        local=SimpleNamespace(host="192.168.1.10", port="51000"),
                        remote=SimpleNamespace(host=raw_ip, port="443"),
                    )
                    live_fields = connection_fields(
                        live,
                        dst_host="",
                        process_path="/usr/lib/firefox/firefox",
                    )
                    self.assertEqual(live_fields["protocol"], expected)
                    self.assertIs(rule_matches_fields(rule, live_fields), True)

    def test_normal_ipv6_and_explicit_v6_tokens_preserved(self):
        conn = firefox_connection(
            dst_ip="2001:db8::1", dst_host="", dst_port=443, protocol="tcp"
        )
        fields = connection_fields(conn)
        self.assertEqual(fields["protocol"], "tcp6")
        rule = build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_ENDPOINT)
        ops = {op.operand: op.data for op in flatten_operators(rule.operator)}
        self.assertEqual(ops[OPERAND_PROTOCOL], "tcp6")
        self.assertIs(rule_matches_fields(rule, fields), True)

        mapped = firefox_connection(
            dst_ip="::ffff:93.184.216.34",
            dst_host="",
            dst_port=443,
            protocol="udp6",
        )
        mapped_fields = connection_fields(mapped)
        self.assertEqual(mapped_fields["protocol"], "udp6")
        mapped_rule = build_rule(
            mapped, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_ENDPOINT
        )
        mapped_ops = {
            op.operand: op.data
            for op in flatten_operators(mapped_rule.operator)
        }
        self.assertEqual(mapped_ops[OPERAND_PROTOCOL], "udp6")
        self.assertIs(rule_matches_fields(mapped_rule, mapped_fields), True)


class RemoteAccessIdentifierTests(unittest.TestCase):
    def test_common_remote_access_and_transfer_tools_match(self):
        for name in (
            "ssh",
            "sshd",
            "scp",
            "sftp",
            "sshfs",
            "mosh",
            "mosh-client",
            "rustdesk",
            "vncviewer",
            "vncconnect",
            "x0vncserver",
            "krdc",
            "remmina",
            "xfreerdp",
            "xfreerdp3",
            "telnet",
            "ssh-askpass",
            "ksshaskpass",
            "adb",
            "teamviewer",
            "anydesk",
            "x11vnc",
            "xrdp",
            "vncserver",
            "kdeconnectd",
        ):
            for identifier in (
                f"/usr/bin/{name}",
                f"/usr/sbin/{name}",
                f"{name} user@example.com",
                f"/opt/apps/{name} --flag",
            ):
                with self.subTest(identifier=identifier):
                    self.assertTrue(is_remote_access_identifier(identifier))

    def test_unrelated_and_substring_names_do_not_match(self):
        for identifier in (
            "/usr/bin/ssh-keygen",
            "/usr/bin/ssh-agent",
            "/usr/bin/ssh-add",
            "/home/user/ssh-notes",
            "/usr/bin/scp-diff",
            "/usr/bin/notsshd",
            "/usr/bin/curl",
            "/usr/lib/firefox/firefox",
            "",
        ):
            with self.subTest(identifier=identifier):
                self.assertFalse(is_remote_access_identifier(identifier))


    def test_central_remote_access_list_matches_autopolicy_and_gui_path(self):
        from gatekeeper import autopolicy

        for name in ("vncconnect", "vnc-connect", "vnc_connect", "x0vncserver"):
            with self.subTest(name=name):
                self.assertIn(name, rules_mod._REMOTE_ACCESS_NAMES)
                self.assertTrue(is_remote_access_identifier(f"/usr/bin/{name}"))
                self.assertTrue(
                    autopolicy._is_remote_access_identifier(f"/usr/bin/{name}")
                )
                self.assertIn(name, autopolicy._remote_access_names())
        self.assertTrue(is_remote_access_identifier("vncconnect"))
        self.assertTrue(is_remote_access_identifier("/usr/bin/vncconnect3"))


class GetRulesFailClosedTests(unittest.TestCase):
    def test_explicit_peer_returns_none_for_absent_offline_or_unsubscribed(self):
        service = GatekeeperService()
        self.assertEqual(service.get_rules(), [])
        self.assertIsNone(service.get_rules(peer="unix:missing"))

        cfg = ui_pb2.ClientConfig(
            id=1, name="test", version="1.6.9", isFirewallRunning=True
        )
        cfg.rules.add().CopyFrom(_simple_rule("r1"))
        cfg.rules.add().CopyFrom(
            _simple_rule("r2", path="/usr/bin/curl")
        )
        service.Subscribe(cfg, _Context("unix:peer-a"))
        # Subscribed but not online yet: explicit reads fail closed.
        self.assertIsNone(service.get_rules(peer="unix:peer-a"))
        # Existing no-peer callers still get the cached list.
        self.assertEqual(
            [r.name for r in service.get_rules()], ["r1", "r2"]
        )

        service._nodes["unix:peer-a"].online = True
        explicit = service.get_rules(peer="unix:peer-a")
        self.assertIsNotNone(explicit)
        self.assertEqual([r.name for r in explicit], ["r1", "r2"])
        explicit[0].name = "mutated"
        self.assertEqual(
            [r.name for r in service.get_rules(peer="unix:peer-a")],
            ["r1", "r2"],
        )

        other = _NodeState(peer="unix:peer-b", online=True, subscribed=False)
        other.rules = [_simple_rule("r3")]
        service._nodes["unix:peer-b"] = other
        self.assertIsNone(service.get_rules(peer="unix:peer-b"))
        self.assertIsNone(service.get_rules(peer="unix:missing"))

    def test_real_server_explicit_peer_goes_none_when_daemon_disconnects(self):
        with tempfile.TemporaryDirectory(
            prefix="gk-getrules-", dir="/tmp/opencode"
        ) as tmp:
            runtime = os.path.join(tmp, "runtime")
            os.makedirs(runtime, mode=0o700)
            socket_uri = "unix://" + os.path.join(tmp, "ui.sock")
            old_xdg = os.environ.get("XDG_RUNTIME_DIR")
            os.environ["XDG_RUNTIME_DIR"] = runtime
            server = GatekeeperServer(socket_uri=socket_uri)
            daemon = MockDaemon(socket_uri=socket_uri, verbose=False)
            try:
                server.start()
                daemon.start()
                deadline = time.monotonic() + 5.0
                peer = None
                while time.monotonic() < deadline:
                    peer = server.service.primary_peer()
                    if (
                        peer
                        and server.service.get_rules(peer=peer) is not None
                    ):
                        break
                    time.sleep(0.02)
                self.assertIsNotNone(peer)
                rules = server.service.get_rules(peer=peer)
                self.assertIsNotNone(rules)
                self.assertEqual(
                    {r.name for r in rules}, {"allow-firefox", "deny-krunner"}
                )
                self.assertIsNone(server.service.get_rules(peer="unix:missing"))

                daemon.disconnect_notifications()
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if server.service.get_rules(peer=peer) is None:
                        break
                    time.sleep(0.02)
                self.assertIsNone(server.service.get_rules(peer=peer))
                # No-peer compatibility remains a list.
                self.assertIsInstance(server.service.get_rules(), list)
            finally:
                daemon.close()
                server.stop()
                if old_xdg is None:
                    os.environ.pop("XDG_RUNTIME_DIR", None)
                else:
                    os.environ["XDG_RUNTIME_DIR"] = old_xdg


class ResolvedTokenIdsTests(unittest.TestCase):
    def test_resolve_pending_reports_exact_ids_for_mixed_live_and_stale(self):
        service = GatekeeperService()
        conn = make_connection("firefox", "example.com")
        reg = service._ask_register(conn, _Context("unix:peer-res"))
        self.assertIsNotNone(reg)
        token = reg[0]

        result = service.resolve_pending(
            [token, 999999],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.resolved_tokens, 1)
        self.assertEqual(result.resolved_token_ids, [token])
        self.assertEqual(result.resolved_groups, 1)

        conn2 = make_connection("firefox", "example.org")
        reg1 = service._ask_register(conn2, _Context("unix:peer-res"))
        reg2 = service._ask_register(conn2, _Context("unix:peer-res"))
        live_tokens = sorted([reg1[0], reg2[0]])
        grouped = service.resolve_pending(
            [live_tokens[1], 888888, live_tokens[0]],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(grouped.ok, grouped.error)
        self.assertEqual(grouped.resolved_tokens, 2)
        self.assertEqual(grouped.resolved_token_ids, live_tokens)

        all_stale = service.resolve_pending(
            [777777, 666666],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(all_stale.ok, all_stale.error)
        self.assertIsNone(all_stale.rule)
        self.assertEqual(all_stale.resolved_tokens, 0)
        self.assertEqual(all_stale.resolved_token_ids, [])

    def test_resolve_pending_groups_reports_exact_ids_for_grouped_and_stale(self):
        service = GatekeeperService()
        conn_a = make_connection("firefox", "example.com")
        conn_b = make_connection("chromium", "example.org")
        a1 = service._ask_register(conn_a, _Context("unix:peer-groups"))
        a2 = service._ask_register(conn_a, _Context("unix:peer-groups"))
        b1 = service._ask_register(conn_b, _Context("unix:peer-groups"))
        expected = sorted([a1[0], a2[0], b1[0]])

        result = service.resolve_pending_groups(
            [[a1[0], 555555, a2[0]], [b1[0], 444444]],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.resolved_tokens, 3)
        self.assertEqual(result.resolved_groups, 2)
        self.assertEqual(result.resolved_token_ids, expected)

        all_stale = service.resolve_pending_groups(
            [[333333], [222222]],
            ACTION_ALLOW,
            DURATION_ONCE,
            scope=SCOPE_APP,
            ignore_stale=True,
        )
        self.assertTrue(all_stale.ok, all_stale.error)
        self.assertIsNone(all_stale.rule)
        self.assertEqual(all_stale.resolved_tokens, 0)
        self.assertEqual(all_stale.resolved_groups, 0)
        self.assertEqual(all_stale.resolved_token_ids, [])


class CrossPeerReservationTests(unittest.TestCase):
    def _service_with_peers(self, *peers):
        service = GatekeeperService()
        for peer in peers:
            node = _NodeState(peer=peer)
            node.online = True
            node.subscribed = True
            service._nodes[peer] = node
        sent = []

        def fake_send(notification, peer=None, timeout=15.0):
            sent.append((peer, notification))
            return OperationResult(True)

        service.send_notification = fake_send
        return service, sent

    def test_cross_peer_reservations_are_isolated(self):
        peer_a = "unix:peer-a"
        peer_b = "unix:peer-b"
        service, _sent = self._service_with_peers(peer_a, peer_b)
        conn = make_connection("firefox", "example.com")

        reg_a = service._ask_register(conn, _Context(peer_a))
        token_a, entry_a, _, connection_a, group_a = reg_a
        resolved_a = service.resolve_pending(
            [token_a], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(resolved_a.ok, resolved_a.error)
        rule_name = resolved_a.rule.name
        self.assertIn((peer_a, rule_name), service._reserved_rule_names)

        # A pending decision on peer B with the same connection gets the same
        # unsuffixed name (peer A's reservation must not leak across peers).
        reg_b = service._ask_register(conn, _Context(peer_b))
        token_b, entry_b, _, connection_b, group_b = reg_b
        resolved_b = service.resolve_pending(
            [token_b], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(resolved_b.ok, resolved_b.error)
        self.assertEqual(resolved_b.rule.name, rule_name)
        self.assertIn((peer_b, rule_name), service._reserved_rule_names)

        # Same-peer blocking is preserved for B while its reservation lives.
        blocked_b = service.add_rule(clone(resolved_a.rule), peer=peer_b)
        self.assertFalse(blocked_b.ok)
        self.assertIn("reserved", (blocked_b.error or "").lower())

        # Releasing B's reservation allows add/edit/restore on B even though
        # A still holds the same name.
        service._record_missed_cancelled(
            entry_b, token_b, peer_b, connection_b, group_b, rule_name
        )
        self.assertNotIn((peer_b, rule_name), service._reserved_rule_names)
        self.assertIn((peer_a, rule_name), service._reserved_rule_names)
        added_b = service.add_rule(clone(resolved_a.rule), peer=peer_b)
        self.assertTrue(added_b.ok, added_b.error)
        edited_b = service.edit_rule(clone(resolved_a.rule), peer=peer_b)
        self.assertTrue(edited_b.ok, edited_b.error)
        restored_b = service.restore_rule(clone(resolved_a.rule), peer=peer_b)
        self.assertTrue(restored_b.ok, restored_b.error)

        # Peer A still rejects the reserved name until its reservation releases.
        blocked_a = service.add_rule(clone(resolved_a.rule), peer=peer_a)
        self.assertFalse(blocked_a.ok)
        self.assertIn("reserved", (blocked_a.error or "").lower())
        service._record_missed_cancelled(
            entry_a, token_a, peer_a, connection_a, group_a, rule_name
        )
        self.assertNotIn((peer_a, rule_name), service._reserved_rule_names)
        added_a = service.add_rule(clone(resolved_a.rule), peer=peer_a)
        self.assertTrue(added_a.ok, added_a.error)

    def test_same_peer_duplicate_name_still_suffixes_and_counts(self):
        peer_a = "unix:peer-a"
        service, _sent = self._service_with_peers(peer_a)
        conn = make_connection("firefox", "example.com")

        first = service._ask_register(conn, _Context(peer_a))
        result_one = service.resolve_pending(
            [first[0]], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(result_one.ok, result_one.error)
        base_name = result_one.rule.name

        second = service._ask_register(conn, _Context(peer_a))
        result_two = service.resolve_pending(
            [second[0]], ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP
        )
        self.assertTrue(result_two.ok, result_two.error)
        self.assertNotEqual(result_two.rule.name, base_name)
        self.assertEqual(result_two.rule.name, base_name + "-1")
        self.assertIn((peer_a, base_name), service._reserved_rule_names)
        self.assertIn((peer_a, base_name + "-1"), service._reserved_rule_names)

        service._record_missed_cancelled(
            second[1], second[0], second[2], second[3], second[4],
            result_two.rule.name,
        )
        self.assertNotIn((peer_a, base_name + "-1"), service._reserved_rule_names)
        self.assertIn((peer_a, base_name), service._reserved_rule_names)
        service._record_missed_cancelled(
            first[1], first[0], first[2], first[3], first[4], base_name
        )
        self.assertNotIn((peer_a, base_name), service._reserved_rule_names)


class MockDaemonCliGuardTests(unittest.TestCase):
    def test_cli_rejects_real_socket_uri_variants_and_symlinks(self):
        variants = [
            "unix:///tmp/osui.sock",
            "unix:/tmp/osui.sock",
            "unix:///tmp/../tmp/osui.sock",
            "unix:///tmp/./osui.sock",
            "unix:///tmp/osui%2Esock",
            "unix:///tmp/osui%2esock",
            "unix:///tmp/osui.sock?x=1",
            "unix:///tmp/osui.sock#frag",
            "unix:///tmp/osui%2Esock%3Fx=1",
            "unix://%2Ftmp%2Fosui.sock",
            "unix:///tmp/osui.sock%00junk",
            "unix:/tmp/osui.sock%00junk",
            "unix:///tmp/osui.sock%00",
            "unix:///tmp/osui.sock%2500junk",
            "unix:///tmp/osui.sock%0A",
            "unix:///tmp/osui%FF.sock",
            "/tmp/osui.sock\x00junk",
        ]
        with tempfile.TemporaryDirectory(
            prefix="gk-cli-guard-", dir="/tmp/opencode"
        ) as tmp:
            link = os.path.join(tmp, "alias.sock")
            os.symlink(REAL_OSUI_SOCKET_PATH, link)
            link2 = os.path.join(tmp, "alias2.sock")
            os.symlink(link, link2)
            variants.extend([link, link2, "unix://" + link, "unix://" + link2])
            for uri in variants:
                with self.subTest(uri=uri):
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        rc = run_cli(["--socket", uri])
                    self.assertEqual(rc, 2)
                    self.assertIn("refusing", stderr.getvalue().lower())

    def test_guard_fails_closed_on_invalid_paths_and_normalization_errors(self):
        from tools import mock_daemon

        for uri in (
            "unix:///tmp/osui.sock%00junk",
            "unix:/tmp/osui.sock%00junk",
            "unix:///tmp/osui.sock%2500junk",
            "unix:///tmp/osui.sock%0A",
            "unix:///tmp/osui%FF.sock",
        ):
            with self.subTest(uri=uri):
                self.assertTrue(mock_daemon._is_real_osui_socket(uri))
        for uri in (
            "unix:///tmp/osui.sock%00junk",
            "unix:/tmp/osui.sock%00junk",
            "unix:///tmp/osui.sock%0A",
            "unix:///tmp/osui%FF.sock",
        ):
            with self.subTest(invalid=uri):
                with self.assertRaises(ValueError):
                    mock_daemon._socket_path_for_cli(uri)
        with self.assertRaises(ValueError):
            mock_daemon._normalized_socket_variants(
                mock_daemon._socket_path_for_cli("unix:///tmp/osui.sock%2500junk")
            )
        self.assertFalse(
            mock_daemon._is_real_osui_socket("unix:///tmp/gatekeeper-safe.sock")
        )
        with mock.patch.object(
            mock_daemon.os.path, "realpath", side_effect=OSError("boom")
        ):
            self.assertTrue(
                mock_daemon._is_real_osui_socket("unix:///tmp/other.sock")
            )



if __name__ == "__main__":
    unittest.main()
