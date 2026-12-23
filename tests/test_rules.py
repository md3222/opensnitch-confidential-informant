"""Unit tests for gatekeeper.rules without any gRPC/network involvement."""

from __future__ import annotations

import os
import re
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gatekeeper.proto_bridge import (
    ACTION_ALLOW,
    ACTION_DENY,
    ACTION_REJECT,
    DURATION_ALWAYS,
    DURATION_ONCE,
    DURATION_TIMED,
    DURATION_UNTIL_RESTART,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_PORT,
    OPERAND_PROCESS_COMMAND,
    OPERAND_PROCESS_ID,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    RULE_TYPE_LIST,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    UI_DURATIONS,
    serialize,
    ui_pb2,
)
from gatekeeper.rules import (
    SCOPE_APP,
    SCOPE_DOMAIN,
    SCOPE_ENDPOINT,
    SCOPE_HOST,
    SCOPES,
    action_label,
    base_domain,
    build_rule,
    connection_fields,
    delete_stub,
    duration_group,
    duration_label,
    flatten_operators,
    friendly_app_name,
    new_unique_name,
    normalize_domain,
    permission_for_connection,
    regexp_domain_pattern,
    rule_description,
    rule_has_dest_constraint,
    rule_matches_fields,
    rule_sentence,
    slug,
    with_enabled,
)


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


class RuleBuildTests(unittest.TestCase):
    def test_build_rule_app_scope_is_simple_complete_rule(self):
        conn = firefox_connection()
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            created=1234567890,
        )
        self.assertIsInstance(rule, ui_pb2.Rule)
        self.assertEqual(rule.name, "allow-always-simple-usr-lib-firefox-firefox")
        self.assertTrue(rule.enabled)
        self.assertFalse(rule.precedence)
        self.assertFalse(rule.nolog)
        self.assertEqual(rule.action, ACTION_ALLOW)
        self.assertEqual(rule.duration, DURATION_ALWAYS)
        self.assertEqual(rule.created, 1234567890)
        self.assertEqual(rule.description, "Firefox can use the internet — Always")
        self.assertEqual(rule.operator.type, RULE_TYPE_SIMPLE)
        self.assertEqual(rule.operator.operand, OPERAND_PROCESS_PATH)
        self.assertEqual(rule.operator.data, "/usr/lib/firefox/firefox")
        self.assertEqual(len(rule.operator.list), 0)
        self.assertFalse(rule_has_dest_constraint(rule))

    def test_build_rule_host_scope_exact_site_list_operator(self):
        conn = firefox_connection(dst_host="WWW.Example.COM.")
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_UNTIL_RESTART,
            scope=SCOPE_HOST,
            created=111,
        )
        self.assertEqual(rule.operator.type, RULE_TYPE_LIST)
        self.assertEqual(len(rule.operator.list), 2)
        children = {op.operand: op for op in rule.operator.list}
        self.assertEqual(set(children), {OPERAND_PROCESS_PATH, OPERAND_DEST_HOST})
        self.assertEqual(children[OPERAND_PROCESS_PATH].type, RULE_TYPE_SIMPLE)
        self.assertEqual(children[OPERAND_PROCESS_PATH].data, "/usr/lib/firefox/firefox")
        self.assertEqual(children[OPERAND_DEST_HOST].type, RULE_TYPE_SIMPLE)
        self.assertEqual(children[OPERAND_DEST_HOST].data, "www.example.com")
        self.assertTrue(rule_has_dest_constraint(rule))
        self.assertEqual(
            rule_sentence(rule),
            "Firefox can reach www.example.com — While app is open",
        )

    def test_build_rule_domain_scope_uses_regexp_base_domain(self):
        conn = firefox_connection(dst_host="api.example.co.uk")
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_DOMAIN,
            created=222,
        )
        self.assertEqual(rule.operator.type, RULE_TYPE_LIST)
        self.assertEqual(len(rule.operator.list), 2)
        children = {op.operand: op for op in rule.operator.list}
        self.assertEqual(children[OPERAND_PROCESS_PATH].operand, OPERAND_PROCESS_PATH)
        host_op = children[OPERAND_DEST_HOST]
        self.assertEqual(host_op.type, RULE_TYPE_REGEXP)
        self.assertEqual(host_op.data, regexp_domain_pattern("example.co.uk"))
        self.assertEqual(host_op.data, r"^(|.*\.)example\.co\.uk$")
        for matching in ("example.co.uk", "api.example.co.uk", "a.b.example.co.uk"):
            self.assertRegex(matching, host_op.data)
        for nonmatching in ("badexample.co.uk", "example.co.uk.evil.com", "example.com"):
            self.assertNotRegex(nonmatching, host_op.data)
        self.assertEqual(
            rule_sentence(rule),
            "Firefox can reach example.co.uk and subdomains — Always",
        )

    def test_build_rule_endpoint_scope_has_ip_port_protocol(self):
        conn = firefox_connection(dst_ip="93.184.216.34", dst_port=443, protocol="tcp")
        rule = build_rule(
            conn,
            ACTION_DENY,
            DURATION_ALWAYS,
            scope=SCOPE_ENDPOINT,
            created=333,
        )
        self.assertEqual(rule.operator.type, RULE_TYPE_LIST)
        self.assertEqual(len(rule.operator.list), 4)
        self.assertEqual(
            [op.operand for op in rule.operator.list],
            [
                OPERAND_PROCESS_PATH,
                OPERAND_DEST_IP,
                OPERAND_DEST_PORT,
                OPERAND_PROTOCOL,
            ],
        )
        self.assertEqual(
            [op.data for op in rule.operator.list],
            ["/usr/lib/firefox/firefox", "93.184.216.34", "443", "tcp"],
        )
        self.assertTrue(all(op.type == RULE_TYPE_SIMPLE for op in rule.operator.list))
        self.assertEqual(
            rule_sentence(rule),
            "Firefox is blocked from reaching 93.184.216.34 on port 443 (TCP) — Always",
        )

    def test_build_rule_scope_errors_without_required_connection_data(self):
        conn = firefox_connection(dst_host="", dst_ip="93.184.216.34")
        with self.assertRaises(ValueError):
            build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_HOST)
        with self.assertRaises(ValueError):
            build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_DOMAIN)

        conn_no_ip = firefox_connection(dst_ip="")
        with self.assertRaises(ValueError):
            build_rule(conn_no_ip, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_ENDPOINT)

        conn_no_proc = ui_pb2.Connection(
            protocol="tcp",
            dst_host="example.com",
            dst_ip="93.184.216.34",
            dst_port=443,
        )
        with self.assertRaises(ValueError):
            build_rule(conn_no_proc, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP)

    def test_build_rule_process_id_and_command_fallbacks(self):
        conn_pid = ui_pb2.Connection(
            protocol="tcp",
            src_ip="192.168.1.10",
            src_port=51000,
            dst_ip="93.184.216.34",
            dst_host="example.com",
            dst_port=443,
            process_id=777,
        )
        rule = build_rule(conn_pid, ACTION_ALLOW, DURATION_ONCE, scope=SCOPE_APP)
        self.assertEqual(rule.operator.operand, OPERAND_PROCESS_ID)
        self.assertEqual(rule.operator.data, "777")
        self.assertEqual(rule.operator.type, RULE_TYPE_SIMPLE)

        conn_cmd = ui_pb2.Connection(
            protocol="tcp",
            dst_ip="93.184.216.34",
            dst_host="example.com",
            dst_port=443,
            process_args=["firefox", "--private-window"],
        )
        rule_cmd = build_rule(conn_cmd, ACTION_DENY, DURATION_ONCE, scope=SCOPE_APP)
        self.assertEqual(rule_cmd.operator.operand, OPERAND_PROCESS_COMMAND)
        self.assertEqual(rule_cmd.operator.data, "firefox --private-window")
        self.assertEqual(rule_cmd.operator.type, RULE_TYPE_SIMPLE)

    def test_duration_validation_allows_only_three_ui_durations(self):
        conn = firefox_connection()
        self.assertEqual(
            tuple(UI_DURATIONS),
            (DURATION_ONCE, DURATION_UNTIL_RESTART, DURATION_ALWAYS),
        )
        self.assertEqual(set(UI_DURATIONS), {"once", "until restart", "always"})
        self.assertTrue(set(UI_DURATIONS).isdisjoint(DURATION_TIMED))

        for duration in UI_DURATIONS:
            rule = build_rule(conn, ACTION_ALLOW, duration, scope=SCOPE_APP)
            self.assertEqual(rule.duration, duration)
            self.assertNotIn(rule.duration, DURATION_TIMED)

        rejected = list(DURATION_TIMED) + [
            "",
            "session",
            "forever",
            "permanent",
            "Always",
            None,
        ]
        for duration in rejected:
            with self.subTest(duration=duration):
                with self.assertRaises(ValueError):
                    build_rule(conn, ACTION_ALLOW, duration, scope=SCOPE_APP)

    def test_action_validation_and_labels(self):
        conn = firefox_connection()
        for action in (ACTION_ALLOW, ACTION_DENY, ACTION_REJECT):
            rule = build_rule(conn, action, DURATION_ALWAYS, scope=SCOPE_APP)
            self.assertEqual(rule.action, action)
        for bad in ("", "accept", "block", "ALLOW", None):
            with self.subTest(action=bad):
                with self.assertRaises(ValueError):
                    build_rule(conn, bad, DURATION_ALWAYS, scope=SCOPE_APP)
        with self.assertRaises(ValueError):
            build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope="internet")
        self.assertEqual(action_label(ACTION_ALLOW), "Allow")
        self.assertEqual(action_label(ACTION_DENY), "Block")
        self.assertEqual(action_label(ACTION_REJECT), "Block")

    def test_unique_names_avoid_collisions_and_stay_within_slug_length(self):
        conn = firefox_connection()
        existing = []
        names = []
        for i in range(3):
            rule = build_rule(
                conn,
                ACTION_ALLOW,
                DURATION_ALWAYS,
                scope=SCOPE_APP,
                existing_names=existing,
                created=100 + i,
            )
            self.assertLessEqual(len(rule.name), 128)
            self.assertRegex(rule.name, r"^[a-z0-9-]+$")
            self.assertNotIn(rule.name, existing)
            if i == 0:
                self.assertEqual(rule.name, "allow-always-simple-usr-lib-firefox-firefox")
            else:
                self.assertEqual(names[0] + f"-{i}", rule.name)
            existing.append(rule.name)
            names.append(rule.name)
        self.assertEqual(len(set(names)), 3)

        long_host = ("a" * 63 + ".") * 3 + "com"
        long_conn = firefox_connection(dst_host=long_host)
        first = build_rule(long_conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_HOST)
        self.assertLessEqual(len(first.name), 128)
        self.assertRegex(first.name, r"^[a-z0-9-]+$")
        second = build_rule(
            long_conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_HOST,
            existing_names=[first.name],
        )
        self.assertNotEqual(first.name, second.name)
        self.assertLessEqual(len(second.name), 128)
        self.assertRegex(second.name, r"^[a-z0-9-]+$")

        self.assertEqual(slug("Hello, World!! / Stuff"), "hello-world-stuff")
        self.assertEqual(slug(""), "rule")
        self.assertEqual(new_unique_name("My Rule", []), "my-rule")
        self.assertEqual(new_unique_name("My Rule", ["my-rule"]), "my-rule-1")
        self.assertEqual(
            new_unique_name("My Rule", ["my-rule", "my-rule-1"]), "my-rule-2"
        )
        long_base = "x" * 200
        long_name = new_unique_name(long_base, {long_base[:128]})
        self.assertLessEqual(len(long_name), 128)
        self.assertNotEqual(long_name, long_base[:128])

    def test_delete_stub_shape_and_with_enabled_copy(self):
        conn = firefox_connection()
        rule = build_rule(
            conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_HOST,
            created=555,
        )
        stub = delete_stub(rule)
        self.assertIsInstance(stub, ui_pb2.Rule)
        self.assertEqual(stub.name, rule.name)
        self.assertFalse(stub.enabled)
        self.assertEqual(stub.action, "")
        self.assertEqual(stub.duration, "")
        self.assertEqual(stub.created, 0)
        self.assertEqual(stub.description, "")
        self.assertFalse(stub.precedence)
        self.assertFalse(stub.nolog)
        self.assertEqual(stub.operator.type, "")
        self.assertEqual(stub.operator.operand, "")
        self.assertEqual(stub.operator.data, "")
        self.assertEqual(len(stub.operator.list), 0)
        self.assertEqual(serialize(delete_stub(rule.name)), serialize(stub))

        original_bytes = serialize(rule)
        disabled = with_enabled(rule, False)
        self.assertFalse(disabled.enabled)
        self.assertTrue(rule.enabled)
        self.assertEqual(serialize(rule), original_bytes)
        self.assertEqual(serialize(disabled.operator), serialize(rule.operator))
        self.assertEqual(disabled.name, rule.name)
        self.assertEqual(disabled.action, rule.action)
        self.assertEqual(disabled.duration, rule.duration)
        reenabled = with_enabled(disabled, True)
        self.assertTrue(reenabled.enabled)
        self.assertFalse(disabled.enabled)

    def test_rule_sentence_plain_english(self):
        conn = firefox_connection()
        allow_app = build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP)
        deny_app = build_rule(conn, ACTION_DENY, DURATION_UNTIL_RESTART, scope=SCOPE_APP)
        allow_host = build_rule(
            conn, ACTION_ALLOW, DURATION_UNTIL_RESTART, scope=SCOPE_HOST
        )
        deny_domain = build_rule(conn, ACTION_DENY, DURATION_ONCE, scope=SCOPE_DOMAIN)
        endpoint = build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_ENDPOINT)

        self.assertEqual(rule_sentence(allow_app), "Firefox can use the internet — Always")
        self.assertEqual(
            rule_sentence(deny_app),
            "Firefox is blocked from using the internet — While app is open",
        )
        self.assertEqual(
            rule_sentence(allow_host),
            "Firefox can reach www.example.com — While app is open",
        )
        self.assertEqual(
            rule_sentence(deny_domain),
            "Firefox is blocked from reaching example.com and subdomains — Once",
        )
        self.assertEqual(
            rule_sentence(endpoint),
            "Firefox can reach 93.184.216.34 on port 443 (TCP) — Always",
        )
        self.assertEqual(rule_description(allow_app), rule_sentence(allow_app))

        custom = ui_pb2.Rule()
        custom.CopyFrom(allow_app)
        custom.description = "My custom sentence"
        self.assertEqual(rule_description(custom), "My custom sentence")

        krunner = firefox_connection(process_path="/usr/bin/krunner")
        self.assertEqual(
            rule_sentence(build_rule(krunner, ACTION_DENY, DURATION_ALWAYS)),
            "KRunner is blocked from using the internet — Always",
        )
        self.assertEqual(friendly_app_name("/usr/lib/firefox/firefox"), "Firefox")
        self.assertEqual(friendly_app_name("/usr/bin/python3"), "Python")

        self.assertEqual(duration_label(DURATION_ONCE), "Once")
        self.assertEqual(duration_label(DURATION_UNTIL_RESTART), "While app is open")
        self.assertEqual(duration_label(DURATION_ALWAYS), "Always")
        self.assertEqual(duration_label("30s"), "Temporary")
        self.assertEqual(duration_group(DURATION_ALWAYS), "permanent")
        self.assertEqual(duration_group(DURATION_UNTIL_RESTART), "session")
        self.assertEqual(duration_group(DURATION_ONCE), "once")

    def test_base_domain_and_normalize_domain(self):
        cases = [
            ("example.com", "example.com"),
            ("www.example.com", "example.com"),
            ("a.b.example.com", "example.com"),
            ("WWW.Example.COM.", "example.com"),
            ("example.co.uk", "example.co.uk"),
            ("www.example.co.uk", "example.co.uk"),
            ("a.b.example.co.uk", "example.co.uk"),
            ("foo.bar.co.uk", "bar.co.uk"),
            ("192.168.1.1", "192.168.1.1"),
            ("[2001:DB8::1]", "2001:db8::1"),
            ("localhost", "localhost"),
            ("", ""),
        ]
        for host, expected in cases:
            with self.subTest(host=host):
                self.assertEqual(base_domain(host), expected)
        self.assertEqual(normalize_domain("  Example.COM.  "), "example.com")
        self.assertEqual(normalize_domain("[2001:DB8::1]"), "2001:db8::1")

    def test_no_timed_duration_literals_or_generation_in_rules_path(self):
        source = (_ROOT / "gatekeeper" / "rules.py").read_text(encoding="utf-8")
        for literal in DURATION_TIMED:
            self.assertNotIn(f'"{literal}"', source)
            self.assertNotIn(f"'{literal}'", source)
        conn = firefox_connection()
        for action in (ACTION_ALLOW, ACTION_DENY, ACTION_REJECT):
            for scope in SCOPES:
                for duration in UI_DURATIONS:
                    rule = build_rule(conn, action, duration, scope=scope, created=1)
                    self.assertIn(rule.duration, UI_DURATIONS)
                    self.assertNotIn(rule.duration, DURATION_TIMED)
        for scope in SCOPES:
            for literal in DURATION_TIMED:
                with self.assertRaises(ValueError):
                    build_rule(conn, ACTION_ALLOW, literal, scope=scope)


class RuleMatchingTests(unittest.TestCase):
    def setUp(self):
        self.conn = firefox_connection(dst_host="WWW.Example.COM.")
        self.fields = connection_fields(self.conn)

    def test_connection_fields_conversion(self):
        fields = self.fields
        self.assertEqual(fields["protocol"], "tcp")
        self.assertEqual(fields["src_ip"], "192.168.1.10")
        self.assertEqual(fields["src_port"], 51000)
        self.assertEqual(fields["dst_ip"], "93.184.216.34")
        self.assertEqual(fields["dst_host"], "WWW.Example.COM.")
        self.assertEqual(fields["dst_port"], 443)
        self.assertEqual(fields["user_id"], 1000)
        self.assertEqual(fields["process_id"], 4242)
        self.assertEqual(fields["process_path"], "/usr/lib/firefox/firefox")
        self.assertEqual(
            fields["process_command"], "/usr/lib/firefox/firefox --new-instance"
        )

        conn_like = SimpleNamespace(
            proto="tcp",
            local=SimpleNamespace(host="[192.168.1.10]", port="51000"),
            remote=SimpleNamespace(host="93.184.216.34", port="443"),
        )
        live_fields = connection_fields(
            conn_like,
            dst_host="Example.COM",
            process_path="/usr/lib/firefox/firefox",
        )
        self.assertEqual(live_fields["protocol"], "tcp")
        self.assertEqual(live_fields["src_ip"], "192.168.1.10")
        self.assertEqual(live_fields["src_port"], 51000)
        self.assertEqual(live_fields["dst_ip"], "93.184.216.34")
        self.assertEqual(live_fields["dst_port"], 443)
        self.assertEqual(live_fields["dst_host"], "Example.COM")
        self.assertEqual(live_fields["process_path"], "/usr/lib/firefox/firefox")

        mapping = {"dst_port": 443}
        self.assertEqual(connection_fields(mapping), mapping)
        self.assertIsNot(connection_fields(mapping), mapping)

    def test_app_rule_match_tri_state_and_disabled(self):
        rule = build_rule(
            self.conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP, created=1
        )
        self.assertIs(rule_matches_fields(rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(rule, {**self.fields, "process_path": "/usr/bin/curl"}),
            False,
        )
        self.assertIsNone(rule_matches_fields(rule, {**self.fields, "process_path": ""}))
        disabled = with_enabled(rule, False)
        self.assertIs(rule_matches_fields(disabled, self.fields), False)

    def test_process_id_user_id_and_unsupported_operands(self):
        pid_conn = firefox_connection(process_path="", process_args=[], process_id=4242)
        pid_rule = build_rule(pid_conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_APP)
        pid_fields = connection_fields(pid_conn)
        self.assertIs(rule_matches_fields(pid_rule, pid_fields), True)
        self.assertIs(
            rule_matches_fields(pid_rule, {**pid_fields, "process_id": 999}), False
        )
        self.assertIsNone(rule_matches_fields(pid_rule, {**pid_fields, "process_id": None}))

        user_rule = ui_pb2.Rule(
            name="user-rule",
            enabled=True,
            action=ACTION_ALLOW,
            duration=DURATION_ALWAYS,
        )
        user_rule.operator.type = RULE_TYPE_SIMPLE
        user_rule.operator.operand = "user.id"
        user_rule.operator.data = "1000"
        self.assertIs(rule_matches_fields(user_rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(user_rule, {**self.fields, "user_id": 1001}), False
        )
        self.assertIsNone(
            rule_matches_fields(user_rule, {**self.fields, "user_id": None})
        )

        unknown_rule = ui_pb2.Rule(
            name="unknown",
            enabled=True,
            action=ACTION_ALLOW,
            duration=DURATION_ALWAYS,
        )
        unknown_rule.operator.type = RULE_TYPE_SIMPLE
        unknown_rule.operator.operand = "iface.out"
        unknown_rule.operator.data = "eth0"
        self.assertIsNone(rule_matches_fields(unknown_rule, self.fields))

        empty_list_rule = ui_pb2.Rule(
            name="empty-list",
            enabled=True,
            action=ACTION_ALLOW,
            duration=DURATION_ALWAYS,
        )
        empty_list_rule.operator.type = RULE_TYPE_LIST
        empty_list_rule.operator.operand = RULE_TYPE_LIST
        self.assertIsNone(rule_matches_fields(empty_list_rule, self.fields))

    def test_host_rule_and_list_tri_state(self):
        host_rule = build_rule(
            self.conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_HOST, created=1
        )
        self.assertIs(rule_matches_fields(host_rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(
                host_rule, {**self.fields, "dst_host": "sub.www.example.com"}
            ),
            False,
        )
        self.assertIs(
            rule_matches_fields(host_rule, {**self.fields, "dst_host": "other.com"}),
            False,
        )
        self.assertIsNone(rule_matches_fields(host_rule, {**self.fields, "dst_host": ""}))

        # List [app AND host] keeps tri-state semantics: False wins, then True,
        # otherwise unknown (None).
        self.assertIs(
            rule_matches_fields(
                host_rule,
                {**self.fields, "process_path": "/usr/bin/curl"},
            ),
            False,
        )
        self.assertIs(
            rule_matches_fields(
                host_rule,
                {**self.fields, "process_path": "", "dst_host": "other.com"},
            ),
            False,
        )
        self.assertIsNone(
            rule_matches_fields(
                host_rule,
                {**self.fields, "process_path": "", "dst_host": "www.example.com"},
            )
        )
        self.assertIsNone(
            rule_matches_fields(
                host_rule, {**self.fields, "process_path": "", "dst_host": ""}
            )
        )

    def test_domain_regexp_rule_matches_domain_and_subdomains(self):
        rule = build_rule(
            self.conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_DOMAIN, created=1
        )
        for host in (
            "www.example.com",
            "example.com",
            "deep.sub.example.com",
            "WWW.EXAMPLE.COM",
        ):
            with self.subTest(host=host):
                self.assertIs(
                    rule_matches_fields(rule, {**self.fields, "dst_host": host}),
                    True,
                )
        for host in ("notexample.com", "example.com.evil.org", "example.org"):
            with self.subTest(host=host):
                self.assertIs(
                    rule_matches_fields(rule, {**self.fields, "dst_host": host}),
                    False,
                )
        self.assertIsNone(
            rule_matches_fields(rule, {**self.fields, "dst_host": ""})
        )

    def test_endpoint_rule_match_and_tri_state(self):
        rule = build_rule(
            self.conn, ACTION_DENY, DURATION_ALWAYS, scope=SCOPE_ENDPOINT, created=1
        )
        self.assertIs(rule_matches_fields(rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(rule, {**self.fields, "dst_ip": "1.2.3.4"}), False
        )
        self.assertIs(
            rule_matches_fields(rule, {**self.fields, "dst_port": 80}), False
        )
        self.assertIs(
            rule_matches_fields(rule, {**self.fields, "protocol": "udp"}), False
        )
        self.assertIsNone(
            rule_matches_fields(rule, {**self.fields, "dst_port": None})
        )
        self.assertIsNone(rule_matches_fields(rule, {**self.fields, "dst_ip": ""}))

    def test_destination_network_operand(self):
        rule = ui_pb2.Rule(
            name="net",
            enabled=True,
            action=ACTION_DENY,
            duration=DURATION_ALWAYS,
        )
        rule.operator.type = RULE_TYPE_SIMPLE
        rule.operator.operand = "dest.network"
        rule.operator.data = "93.184.216.0/24"
        self.assertIs(rule_matches_fields(rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(rule, {**self.fields, "dst_ip": "1.2.3.4"}), False
        )
        self.assertIsNone(
            rule_matches_fields(rule, {**self.fields, "dst_ip": ""})
        )

    def test_permission_for_connection(self):
        older_allow = build_rule(
            self.conn,
            ACTION_ALLOW,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            created=100,
        )
        newer_deny = build_rule(
            self.conn,
            ACTION_DENY,
            DURATION_ALWAYS,
            scope=SCOPE_APP,
            created=200,
        )
        rule, action = permission_for_connection([older_allow, newer_deny], self.fields)
        self.assertEqual(rule.name, newer_deny.name)
        self.assertEqual(action, ACTION_DENY)

        precedence_allow = ui_pb2.Rule()
        precedence_allow.CopyFrom(older_allow)
        precedence_allow.name = "allow-precedence"
        precedence_allow.precedence = True
        rule, action = permission_for_connection(
            [precedence_allow, newer_deny], self.fields
        )
        self.assertEqual(rule.name, "allow-precedence")
        self.assertEqual(action, ACTION_ALLOW)

        # Precedence depends on sorted name order like the daemon's
        # FindFirstMatch: a deny sorting first still short-circuits.
        later_precedence = ui_pb2.Rule()
        later_precedence.CopyFrom(older_allow)
        later_precedence.name = "zz-precedence-allow"
        later_precedence.precedence = True
        rule, action = permission_for_connection(
            [later_precedence, newer_deny], self.fields
        )
        self.assertEqual(rule.name, newer_deny.name)
        self.assertEqual(action, ACTION_DENY)

        # A global deny beats a newer matching allow.
        global_deny = ui_pb2.Rule(
            name="aaa-deny-global",
            enabled=True,
            action=ACTION_DENY,
            duration=DURATION_ALWAYS,
            created=1,
        )
        global_deny.operator.type = RULE_TYPE_SIMPLE
        global_deny.operator.operand = OPERAND_DEST_HOST
        global_deny.operator.data = "www.example.com"
        newer_allow = ui_pb2.Rule()
        newer_allow.CopyFrom(older_allow)
        newer_allow.name = "zzz-allow-newer"
        newer_allow.created = 999999
        rule, action = permission_for_connection(
            [newer_allow, global_deny], self.fields
        )
        self.assertEqual(rule.name, "aaa-deny-global")
        self.assertEqual(action, ACTION_DENY)

        # Between multiple matching allows the last one by sorted name wins,
        # not the newest created timestamp.
        allow_a = ui_pb2.Rule()
        allow_a.CopyFrom(older_allow)
        allow_a.name = "aa-allow"
        allow_a.created = 500
        allow_z = ui_pb2.Rule()
        allow_z.CopyFrom(older_allow)
        allow_z.name = "zz-allow"
        allow_z.created = 10
        rule, action = permission_for_connection([allow_a, allow_z], self.fields)
        self.assertEqual(rule.name, "zz-allow")
        self.assertEqual(action, ACTION_ALLOW)
        rule, action = permission_for_connection([allow_z, allow_a], self.fields)
        self.assertEqual(rule.name, "zz-allow")
        self.assertEqual(action, ACTION_ALLOW)

        self.assertEqual(
            permission_for_connection([with_enabled(older_allow, False)], self.fields),
            (None, None),
        )
        self.assertEqual(
            permission_for_connection(
                [older_allow], {**self.fields, "process_path": "/usr/bin/other"}
            ),
            (None, None),
        )
        self.assertEqual(
            permission_for_connection(
                [older_allow], {**self.fields, "process_path": ""}
            ),
            (None, None),
        )

    def test_flatten_operators_and_regexp_helpers(self):
        conn = firefox_connection()
        rule = build_rule(conn, ACTION_ALLOW, DURATION_ALWAYS, scope=SCOPE_ENDPOINT)
        leaves = flatten_operators(rule.operator)
        self.assertEqual(len(leaves), 4)
        self.assertTrue(all(op.type == RULE_TYPE_SIMPLE for op in leaves))
        self.assertEqual(flatten_operators(None), [])
        self.assertIn(r"example\.com", regexp_domain_pattern("Example.COM."))


if __name__ == "__main__":
    unittest.main()
