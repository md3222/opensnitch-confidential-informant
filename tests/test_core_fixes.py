"""Regression tests for core fixes in rules, services and the GUI controller.

Run with:
    QT_QPA_PLATFORM=offscreen python3 -m unittest tests.test_rules tests.test_core_fixes -v
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PyQt5 import QtWidgets  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402

from gatekeeper import rules as rules_mod  # noqa: E402
from gatekeeper.daemon_server import OperationResult, PendingInfo  # noqa: E402
from gatekeeper.gui.controller import (  # noqa: E402
    CoreBridge,
    GatekeeperController,
)
from gatekeeper.proto_bridge import (  # noqa: E402
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    OPERAND_DEST_HOST,
    OPERAND_DEST_IP,
    OPERAND_DEST_NETWORK,
    OPERAND_DEST_PORT,
    OPERAND_PROCESS_COMMAND,
    OPERAND_PROCESS_ID,
    OPERAND_PROCESS_PATH,
    OPERAND_PROTOCOL,
    OPERAND_USER_ID,
    RULE_TYPE_LIST,
    RULE_TYPE_NETWORK,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    clone,
    ui_pb2,
)
from gatekeeper.rules import (  # noqa: E402
    base_domain,
    permission_for_connection,
    rule_matches_fields,
)
from gatekeeper.services import (  # noqa: E402
    LinuxService,
    SERVICE_BY_KEY,
    _clean_ports,
    build_service_block_rule,
    format_port_ranges,
    matching_service_rules,
    ports_label,
    rule_matches_service,
)


def make_rule(
    op_type: str,
    operand: str,
    data: str,
    *,
    name: str = "test-rule",
    action: str = ACTION_ALLOW,
    sensitive: bool = False,
    created: int = 1,
    precedence: bool = False,
) -> ui_pb2.Rule:
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        precedence=precedence,
        action=action,
        duration=DURATION_ALWAYS,
        created=created,
    )
    rule.operator.type = op_type
    rule.operator.operand = operand
    rule.operator.data = data
    rule.operator.sensitive = sensitive
    return rule


def make_list_rule(children, *, name="list-rule", action=ACTION_ALLOW, created=1):
    rule = ui_pb2.Rule(
        name=name,
        enabled=True,
        precedence=False,
        action=action,
        duration=DURATION_ALWAYS,
        created=created,
    )
    rule.operator.type = RULE_TYPE_LIST
    rule.operator.operand = RULE_TYPE_LIST
    for child in children:
        nested = rule.operator.list.add()
        if hasattr(child, "operator"):
            nested.CopyFrom(child.operator)
        else:
            nested.CopyFrom(child)
    return rule


class RuleMatchingDispatchTests(unittest.TestCase):
    def setUp(self):
        self.fields = {
            "process_path": "/usr/lib/firefox/Firefox",
            "process_command": "/usr/bin/Firefox --new-instance",
            "process_id": 4242,
            "user_id": 1000,
            "dst_ip": "2001:0DB8::1",
            "dst_host": "WWW.Example.COM.",
            "dst_port": 443,
            "protocol": "tcp6",
            "src_ip": "192.168.1.10",
            "src_port": 51000,
        }

    def test_simple_path_and_command_case_sensitivity_matches_daemon(self):
        path_rule = make_rule(
            RULE_TYPE_SIMPLE, OPERAND_PROCESS_PATH, "/USR/LIB/FIREFOX/FIREFOX"
        )
        self.assertIs(rule_matches_fields(path_rule, self.fields), True)
        command_rule = make_rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_COMMAND,
            "/usr/bin/firefox --NEW-INSTANCE",
        )
        self.assertIs(rule_matches_fields(command_rule, self.fields), True)
        sensitive_rule = make_rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_PATH,
            "/usr/lib/firefox/firefox",
            sensitive=True,
        )
        # OpenSnitch simpleCmp is exact when Sensitive=true; EqualFold otherwise.
        self.assertIs(rule_matches_fields(sensitive_rule, self.fields), False)
        exact_sensitive = make_rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_PATH,
            "/usr/lib/firefox/Firefox",
            sensitive=True,
        )
        self.assertIs(rule_matches_fields(exact_sensitive, self.fields), True)
        self.assertIsNone(
            rule_matches_fields(path_rule, {**self.fields, "process_path": ""})
        )

    def test_regexp_dispatch_applies_to_all_sensible_operands(self):
        cases = [
            (OPERAND_PROCESS_PATH, r"^/usr/lib/firefox/", self.fields),
            (OPERAND_PROCESS_COMMAND, r"--new-instance$", self.fields),
            (OPERAND_PROCESS_ID, r"^42\d+$", self.fields),
            (OPERAND_USER_ID, r"^1000$", self.fields),
            (OPERAND_DEST_IP, r"^2001:db8::1$", self.fields),
            (OPERAND_DEST_HOST, r"^WWW\.Example\.COM$", self.fields),
            (OPERAND_DEST_PORT, r"^44[0-9]$", self.fields),
            (OPERAND_PROTOCOL, r"^tcp6$", self.fields),
        ]
        for operand, pattern, fields in cases:
            with self.subTest(operand=operand):
                rule = make_rule(RULE_TYPE_REGEXP, operand, pattern, sensitive=True)
                self.assertIs(rule_matches_fields(rule, fields), True)
                self.assertIs(
                    rule_matches_fields(rule, {**fields, operand_field(operand): ""}),
                    None,
                )

        mismatch = make_rule(RULE_TYPE_REGEXP, OPERAND_PROCESS_PATH, r"^/usr/bin/")
        self.assertIs(rule_matches_fields(mismatch, self.fields), False)
        malformed = make_rule(RULE_TYPE_REGEXP, OPERAND_PROCESS_PATH, "(")
        self.assertIs(rule_matches_fields(malformed, self.fields), False)

    def test_network_rules_and_cidr_on_dest_ip(self):
        v6_rule = make_rule(RULE_TYPE_NETWORK, OPERAND_DEST_IP, "2001:db8::/32")
        self.assertIs(rule_matches_fields(v6_rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(v6_rule, {**self.fields, "dst_ip": "2001:db9::1"}),
            False,
        )
        self.assertIsNone(
            rule_matches_fields(v6_rule, {**self.fields, "dst_ip": ""})
        )

        v4_rule = make_rule(RULE_TYPE_SIMPLE, OPERAND_DEST_IP, "93.184.216.0/24")
        self.assertIs(
            rule_matches_fields(v4_rule, {**self.fields, "dst_ip": "93.184.216.34"}),
            True,
        )
        self.assertIs(
            rule_matches_fields(v4_rule, {**self.fields, "dst_ip": "1.2.3.4"}),
            False,
        )
        invalid_cidr = make_rule(RULE_TYPE_NETWORK, OPERAND_DEST_IP, "not-a-cidr")
        self.assertIs(rule_matches_fields(invalid_cidr, self.fields), False)

        network_rule = make_rule(
            RULE_TYPE_NETWORK, OPERAND_DEST_NETWORK, "2001:db8::/48"
        )
        self.assertIs(rule_matches_fields(network_rule, self.fields), True)

    def test_list_semantics_remain_tri_state_and_and(self):
        child_a = make_rule(RULE_TYPE_REGEXP, OPERAND_PROCESS_PATH, r"firefox$")
        child_b = make_rule(RULE_TYPE_NETWORK, OPERAND_DEST_IP, "2001:db8::/32")
        rule = make_list_rule([child_a, child_b])
        self.assertIs(rule_matches_fields(rule, self.fields), True)
        self.assertIs(
            rule_matches_fields(rule, {**self.fields, "dst_ip": "1.2.3.4"}), False
        )
        self.assertIsNone(
            rule_matches_fields(rule, {**self.fields, "process_path": ""})
        )
        self.assertIs(
            rule_matches_fields(
                rule,
                {
                    **self.fields,
                    "dst_ip": "",
                    "process_path": "/usr/bin/curl",
                },
            ),
            False,
        )


def operand_field(operand: str) -> str:
    return {
        OPERAND_PROCESS_PATH: "process_path",
        OPERAND_PROCESS_COMMAND: "process_command",
        OPERAND_PROCESS_ID: "process_id",
        OPERAND_USER_ID: "user_id",
        OPERAND_DEST_IP: "dst_ip",
        OPERAND_DEST_HOST: "dst_host",
        OPERAND_DEST_PORT: "dst_port",
        OPERAND_PROTOCOL: "protocol",
    }[operand]


class BaselineAndParserTests(unittest.TestCase):
    def test_permission_semantics(self):
        fields = {
            "protocol": "tcp",
            "dst_ip": "93.184.216.34",
            "dst_host": "www.example.com",
            "dst_port": 443,
            "process_path": "/usr/lib/firefox/firefox",
            "process_command": "",
            "process_id": 42,
            "user_id": 1000,
        }
        allow_old = make_rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_PATH,
            "/usr/lib/firefox/firefox",
            name="allow-a",
            created=999,
        )
        allow_new = clone(allow_old)
        allow_new.name = "allow-z"
        allow_new.created = 1
        # Sorted name order picks the last matching allow, not newest created.
        rule, action = permission_for_connection([allow_old, allow_new], fields)
        self.assertEqual((rule.name, action), ("allow-z", ACTION_ALLOW))

        deny = clone(allow_old)
        deny.name = "deny-rule"
        deny.action = ACTION_DENY
        deny.created = 0
        rule, action = permission_for_connection([allow_new, deny], fields)
        self.assertEqual((rule.name, action), ("deny-rule", ACTION_DENY))

        precedence = clone(allow_old)
        precedence.name = "aaa-precedence-allow"
        precedence.precedence = True
        rule, action = permission_for_connection([deny, precedence], fields)
        self.assertEqual((rule.name, action), ("aaa-precedence-allow", ACTION_ALLOW))

        later_precedence = clone(precedence)
        later_precedence.name = "zzz-precedence-allow"
        rule, action = permission_for_connection([deny, later_precedence], fields)
        self.assertEqual((rule.name, action), ("deny-rule", ACTION_DENY))


class BaseDomainHardeningTests(unittest.TestCase):
    def test_existing_behavior_preserved(self):
        cases = [
            ("example.com", "example.com"),
            ("www.example.com", "example.com"),
            ("a.b.example.com", "example.com"),
            ("example.co.uk", "example.co.uk"),
            ("www.example.co.uk", "example.co.uk"),
            ("foo.bar.co.uk", "bar.co.uk"),
            ("a.b.cafe", "b.cafe"),
            ("myapp.github.io", "myapp.github.io"),
            ("www.myapp.github.io", "www.myapp.github.io"),
            ("192.168.1.1", "192.168.1.1"),
            ("[2001:DB8::1]", "2001:db8::1"),
        ]
        for host, expected in cases:
            with self.subTest(host=host):
                self.assertEqual(base_domain(host), expected)

    def test_shared_private_and_public_suffixes_do_not_overgrant(self):
        shared_hosts = [
            "fn.cloudfunctions.net",
            "region-proj.cloudfunctions.net",
            "myblog.blogspot.co.uk",
            "www.myblog.blogspot.co.uk",
            "myblog.blogspot.de",
            "user.tumblr.com",
            "workspace.notion.site",
            "endpoint.azureedge.net",
            "bucket.storage.googleapis.com",
            "app.vercel.app",
            "app.ngrok-free.app",
        ]
        for host in shared_hosts:
            with self.subTest(host=host):
                self.assertEqual(base_domain(host), host)

        # Public suffixes keep one registrable label above the suffix rather
        # than returning the shared public suffix itself.
        public_cases = [
            ("something.kiev.ua", "something.kiev.ua"),
            ("www.something.kiev.ua", "something.kiev.ua"),
            ("foo.com.ua", "foo.com.ua"),
            ("foo.msk.ru", "foo.msk.ru"),
            ("www.example.com.au", "example.com.au"),
            ("www.example.co.jp", "example.co.jp"),
        ]
        for host, expected in public_cases:
            with self.subTest(host=host):
                self.assertEqual(base_domain(host), expected)
                self.assertNotIn(
                    base_domain(host),
                    {"kiev.ua", "ua", "msk.ru", "ru", "com.au", "co.jp"},
                )

    def test_fallback_fails_closed_for_unknown_deep_cctld_suffix(self):
        # Simulate a system without PSL/libpsl data to exercise the embedded
        # fallback heuristic.
        with mock.patch.object(
            rules_mod, "_registrable_from_psl_file", return_value=None
        ), mock.patch.object(
            rules_mod, "_registrable_from_libpsl", return_value=None
        ):
            self.assertEqual(base_domain("www.example.de"), "example.de")
            self.assertEqual(base_domain("foo.kiev.ua"), "foo.kiev.ua")
            self.assertEqual(base_domain("foo.bar.random-region.ua"), "foo.bar.random-region.ua")
            self.assertEqual(base_domain("a.b.example.co.uk"), "example.co.uk")


def make_view(
    *,
    remote_host="93.184.216.34",
    remote_port=443,
    proto="tcp",
    app_path="/usr/lib/firefox/firefox",
    ptr_host="",
    fields=None,
):
    return SimpleNamespace(
        remote_host=remote_host,
        remote_port=remote_port,
        proto=proto,
        app_path=app_path,
        dst_host=ptr_host,
        fields=fields or {"protocol": proto},
    )


def make_connection(
    *,
    dst_ip="93.184.216.34",
    dst_host="www.example.com",
    dst_port=443,
    protocol="tcp",
    process_path="/usr/lib/firefox/firefox",
):
    return ui_pb2.Connection(
        protocol=protocol,
        src_ip="192.168.1.10",
        src_port=51000,
        dst_ip=dst_ip,
        dst_host=dst_host,
        dst_port=dst_port,
        process_id=42,
        user_id=1000,
        process_path=process_path,
        process_args=["firefox"],
    )


class SameConnectionTests(unittest.TestCase):
    def setUp(self):
        self.controller = SimpleNamespace()

    def same(self, view, conn):
        return GatekeeperController._same_connection(self.controller, view, conn)

    def test_ip_match_ignores_ptr_vs_dns_hostname_difference(self):
        conn = make_connection(dst_host="www.example.com")
        view = make_view(ptr_host="ec2-93-184-216-34.compute.amazonaws.com")
        self.assertTrue(self.same(view, conn))
        self.assertTrue(self.same(make_view(ptr_host=""), conn))
        self.assertTrue(self.same(make_view(ptr_host="other.example.net"), conn))

        wrong_ip = make_view(remote_host="93.184.216.35", ptr_host="www.example.com")
        self.assertFalse(self.same(wrong_ip, conn))
        wrong_port = make_view(remote_port=80, ptr_host="www.example.com")
        self.assertFalse(self.same(wrong_port, conn))
        wrong_proto = make_view(proto="udp", ptr_host="www.example.com")
        self.assertFalse(self.same(wrong_proto, conn))

    def test_ipv6_protocol_and_address_normalization(self):
        conn = make_connection(
            dst_ip="2001:DB8:0:0::1",
            dst_host="",
            dst_port=443,
            protocol="tcp6",
        )
        view = make_view(
            remote_host="[2001:db8::1]",
            remote_port=443,
            proto="tcp",
            ptr_host="",
        )
        self.assertTrue(self.same(view, conn))

        udp_conn = make_connection(
            dst_ip="2001:db8::1", dst_host="", dst_port=443, protocol="udp6"
        )
        udp_view = make_view(
            remote_host="2001:db8::1", remote_port=443, proto="udp"
        )
        self.assertTrue(self.same(udp_view, udp_conn))
        wrong_view = make_view(
            remote_host="2001:db8::1", remote_port=443, proto="tcp"
        )
        self.assertFalse(self.same(wrong_view, udp_conn))

    def test_ipv6_zone_forms_match_pending_and_live_rows(self):
        for pending_ip in ("[fe80::1]%eth0", "[fe80::1%eth0]", "fe80::1%eth0"):
            with self.subTest(pending_ip=pending_ip):
                conn = make_connection(
                    dst_ip=pending_ip,
                    dst_host="",
                    dst_port=443,
                    protocol="tcp6",
                )
                for live_host in (
                    "[fe80::1]%eth0",
                    "[fe80::1%eth0]",
                    "fe80::1%eth0",
                    "[fe80::1]",
                ):
                    view = make_view(
                        remote_host=live_host,
                        remote_port=443,
                        proto="tcp",
                        ptr_host="",
                    )
                    self.assertTrue(self.same(view, conn))
        pending = PendingInfo(
            token=9,
            peer="unix:test",
            connection=make_connection(
                dst_ip="[fe80::1]%eth0",
                dst_host="",
                dst_port=443,
                protocol="tcp6",
            ),
            created=1.0,
            group_key=("unix:test",),
        )
        fake = SimpleNamespace(_pending=[pending])
        fake._same_connection = lambda view, conn: self.same(view, conn)
        view = make_view(
            remote_host="[fe80::1]%eth0",
            remote_port=443,
            proto="tcp",
            ptr_host="",
        )
        self.assertEqual(
            GatekeeperController.pending_group_tokens_for_view(fake, view),
            [[9]],
        )

    def test_ip_absent_stays_conservative_and_tokens_match(self):
        conn = make_connection(dst_ip="", dst_host="example.com")
        # Without an IP, an empty PTR cannot be assumed to equal DNS.
        self.assertFalse(self.same(make_view(remote_host="93.184.216.34"), conn))
        self.assertTrue(
            self.same(
                make_view(remote_host="93.184.216.34", ptr_host="example.com"),
                conn,
            )
        )
        self.assertFalse(
            self.same(
                make_view(remote_host="93.184.216.34", ptr_host="other.com"),
                conn,
            )
        )

        pending = PendingInfo(
            token=7,
            peer="unix:test",
            connection=make_connection(dst_host="www.example.com"),
            created=1.0,
            group_key=("unix:test",),
        )
        fake = SimpleNamespace(_pending=[pending])
        fake._same_connection = lambda view, conn: self.same(view, conn)
        view = make_view(ptr_host="ec2-93-184-216-34.amazonaws.com")
        self.assertEqual(
            GatekeeperController.pending_tokens_for_view(fake, view), [7]
        )


class FakeService:
    def __init__(self, rules, bridge):
        self._rules = [clone(rule) for rule in rules]
        self.bridge = bridge
        self.fail_delete: set[str] = set()
        self.add_calls = 0
        self.edit_calls = 0

    def _emit_rules(self):
        self.bridge.emit_event("rules_changed", {"rules": self.get_rules()})

    def get_rules(self):
        return [clone(rule) for rule in self._rules]

    def add_rule(self, rule):
        self.add_calls += 1
        self._rules.append(clone(rule))
        self._emit_rules()
        return OperationResult(True, rule=clone(rule))

    def edit_rule(self, rule):
        self.edit_calls += 1
        for idx, current in enumerate(self._rules):
            if current.name == rule.name:
                self._rules[idx] = clone(rule)
                self._emit_rules()
                return OperationResult(True, rule=clone(rule))
        return OperationResult(False, "not found")

    def toggle_rule(self, rule_or_name, enabled):
        name = (
            rule_or_name
            if isinstance(rule_or_name, str)
            else rule_or_name.name
        )
        if name in getattr(self, "fail_toggle", set()):
            return OperationResult(False, f"refusing to toggle {name}")
        for idx, current in enumerate(self._rules):
            if current.name == name:
                updated = clone(current)
                updated.enabled = bool(enabled)
                self._rules[idx] = updated
                self._emit_rules()
                return OperationResult(True, rule=clone(updated))
        return OperationResult(False, "not found")

    def delete_rule(self, rule_or_name):
        name = rule_or_name if isinstance(rule_or_name, str) else rule_or_name.name
        if name in self.fail_delete:
            return OperationResult(False, f"refusing to delete {name}")
        for idx, current in enumerate(self._rules):
            if current.name == name:
                removed = self._rules.pop(idx)
                self._emit_rules()
                return OperationResult(True, rule=clone(removed))
        return OperationResult(False, "not found")

    def restore_rule(self, rule):
        for idx, current in enumerate(self._rules):
            if current.name == rule.name:
                self._rules[idx] = clone(rule)
                break
        else:
            self._rules.append(clone(rule))
        self._emit_rules()
        return OperationResult(True, rule=clone(rule))

    def pending_snapshot(self):
        return []

    def get_missed(self):
        return []

    def primary_status(self):
        return {
            "connected": True,
            "protected": True,
            "subscribed": True,
            "version": "1.6.9",
            "rules": self.get_rules(),
        }


class ServicePortHelperTests(unittest.TestCase):
    def test_malformed_ports_are_ignored(self):
        malformed = [
            "443",
            "abc",
            None,
            [],
            {},
            float("inf"),
            float("nan"),
            -1,
            0,
            70000,
            True,
            443.5,
            "631",
            515,
            9100,
        ]
        self.assertEqual(format_port_ranges(malformed), "443, 515, 631, 9100")
        self.assertEqual(
            format_port_ranges(["137", "138", "139", "bad", 445]),
            "137–139, 445",
        )
        self.assertEqual(ports_label(["abc", None]), "port")
        self.assertEqual(ports_label([443, "443", 443.0]), "port 443")
        self.assertEqual(ports_label([443, 444]), "ports 443, 444")
        self.assertEqual(format_port_ranges(None), "")
        self.assertEqual(format_port_ranges(123), "")

    def test_string_containers_are_not_treated_as_port_iterables(self):
        for container in ("443", b"443", bytearray(b"443")):
            with self.subTest(container=container):
                self.assertEqual(_clean_ports(container), ())
                self.assertEqual(format_port_ranges(container), "")
                self.assertEqual(ports_label(container), "port")
        self.assertEqual(_clean_ports((p for p in (443, 445, 443))), (443, 445))
        self.assertEqual(
            format_port_ranges(iter([80, 81, 82, 443])), "80–82, 443"
        )
        self.assertEqual(ports_label({443, 445}), "ports 443, 445")

    def test_service_block_rule_ignores_bad_ports(self):
        service = LinuxService(
            "badports",
            "Broken ports",
            ("abc", None, float("inf"), 80, 70000, 443),
            "test",
        )
        rule = build_service_block_rule(service)
        self.assertEqual(rule.operator.data, "^(80|443)$")


class ServicePresetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.bridge = CoreBridge()

    def _make_controller(self, rules):
        self.service = FakeService(rules, self.bridge)
        settings = QSettings(
            os.path.join(self.tempdir.name, "gatekeeper.ini"),
            QSettings.IniFormat,
        )
        controller = GatekeeperController(
            self.service,
            self.bridge,
            "unix:///tmp/gatekeeper-core-fixes-test.sock",
            settings=settings,
            whois_enabled=False,
            sample_interval=10.0,
        )
        self.addCleanup(controller.shutdown)
        controller._refresh_rules()
        return controller

    def _wait_async(self, fn, timeout=3.0):
        holder = {}

        def callback(result):
            holder["result"] = result

        fn(callback)
        deadline = time.monotonic() + timeout
        while "result" not in holder and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.assertIn("result", holder, "async operation did not finish")
        # Let queued rules_changed events refresh the controller cache.
        for _ in range(5):
            self.app.processEvents()
            time.sleep(0.002)
        return holder["result"]

    def _google_rule(self, name="block-major-google", enabled=True):
        rule = build_service_block_rule(SERVICE_BY_KEY["google"])
        rule.name = name
        rule.enabled = enabled
        return rule

    def test_uncheck_removes_all_active_duplicates_and_preserves_disabled(self):
        rules = [
            self._google_rule("block-major-google", enabled=True),
            self._google_rule("block-major-google-1", enabled=True),
            self._google_rule("block-major-google-2", enabled=False),
        ]
        controller = self._make_controller(rules)
        self.assertEqual(controller.blocked_service_keys(), {"google"})

        result = self._wait_async(
            lambda cb: controller.set_service_block_async("google", False, cb)
        )
        self.assertTrue(result.ok, result.error)
        remaining = self.service.get_rules()
        self.assertEqual([r.name for r in remaining], ["block-major-google-2"])
        self.assertFalse(remaining[0].enabled)
        self.assertEqual(controller.blocked_service_keys(), set())
        self.assertEqual(result.rule.name, "block-major-google")

    def test_uncheck_deletes_active_rule_even_when_disabled_duplicate_sorts_first(self):
        rules = [
            self._google_rule("block-major-google", enabled=False),
            self._google_rule("block-major-google-1", enabled=True),
        ]
        controller = self._make_controller(rules)
        self.assertEqual(controller.blocked_service_keys(), {"google"})
        result = self._wait_async(
            lambda cb: controller.set_service_block_async("google", False, cb)
        )
        self.assertTrue(result.ok, result.error)
        remaining = self.service.get_rules()
        self.assertEqual([r.name for r in remaining], ["block-major-google"])
        self.assertTrue(
            rule_matches_service(remaining[0], SERVICE_BY_KEY["google"])
        )
        self.assertFalse(remaining[0].enabled)
        self.assertEqual(controller.blocked_service_keys(), set())

    def test_enable_is_deterministic_and_preserves_previous_state(self):
        rules = [
            self._google_rule("block-major-google", enabled=False),
            self._google_rule("block-major-google-1", enabled=False),
        ]
        controller = self._make_controller(rules)
        self.assertEqual(controller.blocked_service_keys(), set())
        result = self._wait_async(
            lambda cb: controller.set_service_block_async("google", True, cb)
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.rule.name, "block-major-google")
        self.assertTrue(result.rule.enabled)
        self.assertIsNotNone(result.previous_rule)
        self.assertFalse(result.previous_rule.enabled)
        self.assertEqual(self.service.add_calls, 0)
        self.assertEqual(
            sorted((r.name, r.enabled) for r in self.service.get_rules()),
            [("block-major-google", True), ("block-major-google-1", False)],
        )
        self.assertEqual(controller.blocked_service_keys(), {"google"})

        # Enabling again is a deterministic no-op and creates no duplicates.
        second = self._wait_async(
            lambda cb: controller.set_service_block_async("google", True, cb)
        )
        self.assertTrue(second.ok, second.error)
        self.assertEqual(second.rule.name, "block-major-google")
        self.assertEqual(self.service.add_calls, 0)
        self.assertEqual(len(self.service.get_rules()), 2)

    def test_enable_creates_rule_only_when_none_matches(self):
        controller = self._make_controller([])
        result = self._wait_async(
            lambda cb: controller.set_service_block_async("google", True, cb)
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.rule.name, "block-major-google")
        self.assertEqual(result.previous_rule, None)
        self.assertEqual(self.service.add_calls, 1)
        self.assertEqual(controller.blocked_service_keys(), {"google"})
        self.assertEqual(
            matching_service_rules(
                self.service.get_rules(), SERVICE_BY_KEY["google"]
            )[0].name,
            "block-major-google",
        )

    def test_reblock_noop_preserves_existing_rule_and_marks_unchanged(self):
        rules = [self._google_rule("block-major-google", enabled=True)]
        controller = self._make_controller(rules)
        result = self._wait_async(
            lambda cb: controller.set_service_block_async("google", True, cb)
        )
        self.assertTrue(result.ok, result.error)
        self.assertEqual(result.rule.name, "block-major-google")
        self.assertIs(getattr(result, "changed", True), False)
        self.assertIsNotNone(result.previous_rule)
        self.assertEqual(result.previous_rule.name, "block-major-google")
        self.assertEqual(self.service.add_calls, 0)
        self.assertEqual(self.service.edit_calls, 0)
        self.assertEqual(
            [(r.name, r.enabled) for r in self.service.get_rules()],
            [("block-major-google", True)],
        )

    def test_linux_port_presets_build_and_match(self):
        cups = SERVICE_BY_KEY["cups"]
        rule = build_service_block_rule(cups)
        self.assertEqual(rule.name, "block-linux-cups")
        self.assertEqual(rule.action, ACTION_DENY)
        self.assertEqual(rule.duration, DURATION_ALWAYS)
        self.assertEqual(rule.operator.operand, OPERAND_DEST_PORT)
        self.assertEqual(rule.operator.type, RULE_TYPE_REGEXP)
        for port in ("631", "515", "9100"):
            self.assertIn(port, rule.operator.data)
        self.assertIn("All apps are blocked from CUPS printing", rule.description)
        self.assertTrue(rule_matches_service(rule, cups))
        self.assertFalse(rule_matches_service(rule, SERVICE_BY_KEY["google"]))
        self.assertTrue(rule_matches_fields(rule, {"dst_port": 631}))
        self.assertTrue(rule_matches_fields(rule, {"dst_port": "9100"}))
        self.assertFalse(rule_matches_fields(rule, {"dst_port": 80}))

    def test_linux_port_preset_toggle_creates_and_removes_rule(self):
        controller = self._make_controller([])
        self.assertNotIn("netbios", controller.blocked_service_keys())
        result = self._wait_async(
            lambda cb: controller.set_service_block_async("netbios", True, cb)
        )
        self.assertTrue(result.ok, result.error)
        rule = result.rule
        self.assertEqual(rule.name, "block-linux-netbios")
        self.assertEqual(rule.operator.operand, OPERAND_DEST_PORT)
        self.assertEqual(rule.operator.type, RULE_TYPE_REGEXP)
        self.assertEqual(
            set(rule.operator.data.strip("^()$").split("|")),
            {"137", "138", "139"},
        )
        self.assertIn("netbios", controller.blocked_service_keys())
        self.assertEqual(
            [
                r.name
                for r in matching_service_rules(
                    self.service.get_rules(), SERVICE_BY_KEY["netbios"]
                )
            ],
            ["block-linux-netbios"],
        )
        remove = self._wait_async(
            lambda cb: controller.set_service_block_async("netbios", False, cb)
        )
        self.assertTrue(remove.ok, remove.error)
        self.assertEqual(self.service.get_rules(), [])
        self.assertNotIn("netbios", controller.blocked_service_keys())

    def test_partial_delete_failure_rolls_back_removed_duplicates(self):
        rules = [
            self._google_rule("block-major-google", enabled=True),
            self._google_rule("block-major-google-1", enabled=True),
        ]
        controller = self._make_controller(rules)
        self.service.fail_delete = {"block-major-google-1"}
        result = self._wait_async(
            lambda cb: controller.set_service_block_async("google", False, cb)
        )
        self.assertFalse(result.ok)
        remaining = {r.name: r.enabled for r in self.service.get_rules()}
        self.assertEqual(
            remaining,
            {"block-major-google": True, "block-major-google-1": True},
        )
        self.assertEqual(controller.blocked_service_keys(), {"google"})


class AppPermissionHardeningTests(unittest.TestCase):
    """App master/permission state follows the daemon's FindFirstMatch."""

    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.bridge = CoreBridge()

    def _make_controller(self, rules):
        self.service = FakeService(rules, self.bridge)
        settings = QSettings(
            os.path.join(self.tempdir.name, "gatekeeper.ini"),
            QSettings.IniFormat,
        )
        controller = GatekeeperController(
            self.service,
            self.bridge,
            "unix:///tmp/gatekeeper-app-permission-test.sock",
            settings=settings,
            whois_enabled=False,
            sample_interval=10.0,
        )
        self.addCleanup(controller.shutdown)
        controller._refresh_rules()
        return controller

    def _wait_async(self, fn, timeout=3.0):
        holder = {}

        def callback(result):
            holder["result"] = result

        fn(callback)
        deadline = time.monotonic() + timeout
        while "result" not in holder and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.assertIn("result", holder, "async operation did not finish")
        for _ in range(5):
            self.app.processEvents()
            time.sleep(0.002)
        return holder["result"]

    def _app_rule(self, name, action, created, path="/usr/lib/firefox/firefox"):
        rule = make_rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_PATH,
            path,
            name=name,
            action=action,
            created=created,
        )
        rule.description = ""
        return rule

    def test_app_permission_state_uses_find_first_match_order(self):
        rules = [
            self._app_rule("aaa-allow", ACTION_ALLOW, 200),
            self._app_rule("zzz-deny", ACTION_DENY, 100),
        ]
        controller = self._make_controller(rules)
        # The alphabetically later deny rule short-circuits FindFirstMatch,
        # even though the older allow rule has a newer timestamp.
        self.assertEqual(
            controller.app_permission_state("/usr/lib/firefox/firefox"),
            "blocked",
        )

    def test_master_allow_disables_conflicting_deny_and_returns_undo_snapshot(self):
        rules = [
            self._app_rule("allow-firefox", ACTION_ALLOW, 200),
            self._app_rule("deny-firefox", ACTION_DENY, 100),
        ]
        controller = self._make_controller(rules)
        self.assertEqual(
            controller.app_permission_state("/usr/lib/firefox/firefox"),
            "blocked",
        )
        result = self._wait_async(
            lambda cb: controller.set_app_permission_async(
                "/usr/lib/firefox/firefox", "allowed", cb
            )
        )
        self.assertTrue(result.ok, result.error)
        previous = getattr(result, "previous_rules", None)
        self.assertIsNotNone(previous)
        self.assertEqual(
            sorted((r.name, r.action, r.enabled) for r in previous),
            [
                ("allow-firefox", ACTION_ALLOW, True),
                ("deny-firefox", ACTION_DENY, True),
            ],
        )
        current = {r.name: r for r in self.service.get_rules()}
        self.assertTrue(current["allow-firefox"].enabled)
        self.assertEqual(current["allow-firefox"].action, ACTION_ALLOW)
        self.assertFalse(current["deny-firefox"].enabled)
        self.assertEqual(
            controller.app_permission_state("/usr/lib/firefox/firefox"),
            "allowed",
        )
        # Undoing restores the conflicting deny rule too.
        for old_rule in previous:
            self.service.restore_rule(old_rule)
        controller._refresh_rules()
        self.assertEqual(
            controller.app_permission_state("/usr/lib/firefox/firefox"),
            "blocked",
        )


    def test_compound_app_rule_is_not_a_whole_app_master_permission(self):
        path = "/usr/lib/firefox/firefox"
        compound = make_list_rule(
            [
                make_rule(
                    RULE_TYPE_SIMPLE, OPERAND_PROCESS_PATH, path
                ),
                make_rule(RULE_TYPE_SIMPLE, OPERAND_USER_ID, "1000"),
            ],
            name="firefox-user-1000",
            action=ACTION_ALLOW,
            created=10,
        )
        compound.description = "Firefox for one user"
        controller = self._make_controller([compound])
        # The compound rule still exists, but the master control only reflects
        # whole-app permissions and must not claim or rewrite it.
        self.assertEqual(controller._app_only_rules(path), [])
        self.assertEqual(controller.app_permission_state(path), "waiting")
        result = self._wait_async(
            lambda cb: controller.set_app_permission_async(
                path, "blocked", cb
            )
        )
        self.assertTrue(result.ok, result.error)
        previous = getattr(result, "previous_rules", None)
        self.assertEqual(previous, [])
        by_name = {r.name: r for r in self.service.get_rules()}
        self.assertEqual(by_name["firefox-user-1000"].action, ACTION_ALLOW)
        self.assertTrue(by_name["firefox-user-1000"].enabled)
        self.assertEqual(len(by_name), 2)
        new_rule = by_name[result.rule.name]
        self.assertEqual(new_rule.action, ACTION_DENY)
        self.assertTrue(new_rule.enabled)
        self.assertEqual(controller.app_permission_state(path), "blocked")


class LookupHelperAutoAllowTests(unittest.TestCase):
    """Gatekeeper's own WHOIS/PTR helpers get ordinary visible allow rules."""

    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.bridge = CoreBridge()

    def _make_controller(self, rules=None, whois_enabled=True):
        self.service = FakeService(rules or [], self.bridge)
        settings = QSettings(
            os.path.join(self.tempdir.name, "gatekeeper.ini"),
            QSettings.IniFormat,
        )
        controller = GatekeeperController(
            self.service,
            self.bridge,
            "unix:///tmp/gatekeeper-lookup-helper-test.sock",
            settings=settings,
            whois_enabled=whois_enabled,
            sample_interval=10.0,
        )
        self.addCleanup(controller.shutdown)
        controller.worker.resolver.enabled = bool(whois_enabled)
        controller._refresh_rules()
        return controller

    def _pump_until(self, predicate, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.app.processEvents()
            if predicate():
                return
            time.sleep(0.005)
        self.app.processEvents()
        self.assertTrue(predicate(), "condition not met before timeout")

    @staticmethod
    def _helper_path(name):
        return {"whois": "/usr/bin/whois", "getent": "/usr/bin/getent"}.get(name)

    def _patch_helpers(self):
        return mock.patch(
            "gatekeeper.gui.controller._trusted_helper_path",
            side_effect=self._helper_path,
        )

    def test_disabled_resolver_creates_no_lookup_rules(self):
        controller = self._make_controller(whois_enabled=False)
        with self._patch_helpers():
            controller._ensure_lookup_helpers_async()
            self._pump_until(lambda: not controller._lookup_helpers_inflight)
        self.assertEqual(self.service.get_rules(), [])
        self.assertEqual(self.service.add_calls, 0)

    def test_adds_visible_always_allow_rules_once(self):
        controller = self._make_controller()
        with self._patch_helpers():
            controller._ensure_lookup_helpers_async()
            self._pump_until(lambda: len(self.service.get_rules()) == 2)
            self._pump_until(lambda: len(controller.rules) == 2)
            rules = controller.rules
            by_path = {}
            for rule in rules:
                self.assertEqual(rule.action, ACTION_ALLOW)
                self.assertEqual(rule.duration, DURATION_ALWAYS)
                self.assertTrue(rule.enabled)
                ops = list(rules_mod.flatten_operators(rule.operator))
                self.assertEqual(len(ops), 1)
                self.assertEqual(ops[0].type, RULE_TYPE_SIMPLE)
                self.assertEqual(ops[0].operand, OPERAND_PROCESS_PATH)
                self.assertIn("Gatekeeper can look up", rule.description)
                by_path[ops[0].data] = rule
            self.assertEqual(
                sorted(by_path), ["/usr/bin/getent", "/usr/bin/whois"]
            )
            self.assertEqual(rule_names := sorted(r.name for r in rules), sorted({r.name for r in rules}))
            self.assertEqual(len(rule_names), 2)
            self.assertEqual(self.service.add_calls, 2)

            # Calling again (for example after a reconnect) is idempotent.
            controller._ensure_lookup_helpers_async()
            self._pump_until(lambda: not controller._lookup_helpers_inflight)
            self.app.processEvents()
            time.sleep(0.05)
            self.app.processEvents()
            self.assertEqual(len(self.service.get_rules()), 2)
            self.assertEqual(self.service.add_calls, 2)

    def test_existing_helper_permission_is_not_overridden(self):
        existing = make_rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_PATH,
            "/usr/bin/whois",
            name="my-whois-deny",
            action=ACTION_DENY,
        )
        existing.description = "User blocked whois"
        controller = self._make_controller(rules=[existing])
        with self._patch_helpers():
            controller._ensure_lookup_helpers_async()
            self._pump_until(lambda: len(self.service.get_rules()) == 2)
            self._pump_until(lambda: len(controller.rules) == 2)
        by_path = {
            op.data: rule
            for rule in controller.rules
            for op in rules_mod.flatten_operators(rule.operator)
            if op.operand == OPERAND_PROCESS_PATH
        }
        self.assertEqual(by_path["/usr/bin/whois"].name, "my-whois-deny")
        self.assertEqual(by_path["/usr/bin/whois"].action, ACTION_DENY)
        self.assertEqual(by_path["/usr/bin/getent"].action, ACTION_ALLOW)
        self.assertEqual(self.service.add_calls, 1)


    def test_helper_creation_retries_once_after_failure(self):
        controller = self._make_controller()
        original_add = self.service.add_rule
        attempts = []

        def flaky_add(rule):
            attempts.append(rule.name)
            if len(attempts) <= 2:
                return OperationResult(False, "daemon reconnecting")
            return original_add(rule)

        self.service.add_rule = flaky_add
        with self._patch_helpers():
            controller._ensure_lookup_helpers_async()
            self._pump_until(
                lambda: len(self.service.get_rules()) == 2
                and not controller._lookup_helpers_inflight,
                timeout=5.0,
            )
            self._pump_until(lambda: len(controller.rules) == 2, timeout=5.0)
        self.assertEqual(len(attempts), 4)
        self.assertEqual(len(self.service.get_rules()), 2)
        self.assertFalse(controller._lookup_helpers_failed)

    def test_helper_creation_replays_event_that_arrives_while_inflight(self):
        controller = self._make_controller()
        original_add = self.service.add_rule
        started = threading.Event()
        release = threading.Event()
        attempts = []

        def blocking_add(rule):
            attempts.append(rule.name)
            if len(attempts) == 1:
                started.set()
                release.wait(3.0)
            if len(attempts) <= 2:
                return OperationResult(False, "daemon reconnecting")
            return original_add(rule)

        self.service.add_rule = blocking_add
        with self._patch_helpers():
            controller._ensure_lookup_helpers_async()
            self.assertTrue(started.wait(2.0))
            # A reconnect/subscribe event arrives while the add is in flight.
            controller._ensure_lookup_helpers_async()
            self.assertTrue(controller._lookup_helpers_retry)
            release.set()
            self._pump_until(
                lambda: len(self.service.get_rules()) == 2
                and not controller._lookup_helpers_inflight,
                timeout=5.0,
            )
            self._pump_until(lambda: len(controller.rules) == 2, timeout=5.0)
        self.assertEqual(len(attempts), 4)
        self.assertEqual(len(self.service.get_rules()), 2)
        self.assertFalse(controller._lookup_helpers_retry)


if __name__ == "__main__":
    unittest.main()
