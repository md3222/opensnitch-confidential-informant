"""Regression tests for review findings and edge cases."""

from __future__ import annotations

import os
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import grpc
from PyQt5 import QtWidgets

from gatekeeper import netcommon as nc

from gatekeeper.daemon_server import GatekeeperServer
from gatekeeper.gui import netwatch_model as nm
from gatekeeper.gui.controller import GatekeeperController
from gatekeeper.gui.pages import PermissionsPage
from gatekeeper.gui.theme import apply_theme
from gatekeeper.gui.widgets import (
    AdvancedDialog,
    _technical_details_for_proto,
    _technical_details_for_view,
    masked_rule_sentence,
)
from gatekeeper.proto_bridge import (
    OPERAND_LIST_DOMAINS,
    RULE_TYPE_LISTS,
    ui_pb2,
    ui_pb2_grpc,
)
from gatekeeper.rules import (
    DESTINATION_OPERANDS,
    base_domain,
    permission_for_connection,
    rule_has_dest_constraint,
    rule_matches_fields,
    rule_sentence,
)
from tools.mock_daemon import make_connection


class CoreRegressionTests(unittest.TestCase):
    def test_immediate_askrule_cancellation_never_leaves_pending_stuck(self):
        with tempfile.TemporaryDirectory() as td:
            sock = f"unix://{td}/osui.sock"
            server = GatekeeperServer(sock)
            server.start()
            try:
                channel = grpc.insecure_channel(sock)
                stub = ui_pb2_grpc.UIStub(channel)
                stub.Subscribe(
                    ui_pb2.ClientConfig(
                        id=1,
                        name="test",
                        version="1.6.9",
                        isFirewallRunning=True,
                        config="{}",
                    ),
                    timeout=3,
                )
                futures = []
                for idx in range(10):
                    fut = stub.AskRule.future(
                        make_connection("firefox", f"example{idx}.com")
                    )
                    fut.cancel()
                    futures.append(fut)
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and server.service.pending_count():
                    time.sleep(0.03)
                self.assertEqual(server.service.pending_count(), 0)
                # Every prompt that reached the server is accounted for as
                # missed (or never arrived); no fabricated decisions/rules.
                self.assertEqual(server.service.get_rules(), [])
                channel.close()
            finally:
                server.stop()

    def test_list_destination_rules_are_not_treated_as_whole_app(self):
        rule = ui_pb2.Rule(
            name="allow-list-domains",
            enabled=True,
            action="allow",
            duration="always",
            created=1,
        )
        rule.operator.type = RULE_TYPE_LISTS
        rule.operator.operand = OPERAND_LIST_DOMAINS
        rule.operator.data = "my-domains"
        self.assertTrue(rule_has_dest_constraint(rule))
        self.assertIn(OPERAND_LIST_DOMAINS, DESTINATION_OPERANDS)
        self.assertIn("domain list", rule_sentence(rule))
        # Lists are not matched locally (tri-state unknown -> not a match).
        found, _action = permission_for_connection(
            [rule],
            {
                "protocol": "tcp",
                "dst_ip": "93.184.216.34",
                "dst_host": "example.com",
                "dst_port": 443,
                "process_path": "/usr/lib/firefox/firefox",
            },
        )
        self.assertIsNone(found)


class SpeedRegressionTests(unittest.TestCase):
    def test_parse_ss_output_extracts_per_socket_byte_counters(self):
        sample = (
            "tcp ESTAB 0 0 10.0.0.2:50000 93.184.216.34:443 users:((\"firefox\",pid=42,fd=3))\n"
            "\t cubic wscale:7,7 bytes_sent:12345 bytes_acked:12345 bytes_received:67890 segs_out:10\n"
            "tcp LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:((\"server\",pid=9,fd=4))\n"
            "\t cubic cwnd:10\n"
            "udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:((\"adb\",pid=7,fd=2))\n"
        )
        conns = nc.parse_ss_output(sample)
        self.assertEqual(len(conns), 3)
        self.assertEqual(conns[0].bytes_sent, 12345)
        self.assertEqual(conns[0].bytes_received, 67890)
        self.assertIsNone(conns[1].bytes_sent)
        self.assertIsNone(conns[1].bytes_received)
        self.assertIsNone(conns[2].bytes_sent)
        self.assertEqual(conns[1].state, "LISTEN")

        # One-direction sockets omit the zero-side counter in ss output.
        one_way = nc.parse_ss_output(
            "tcp ESTAB 0 0 127.0.0.1:40000 127.0.0.1:40001 users:((\"app\",pid=1,fd=2))\n"
            "\t cubic bytes_received:5000 segs_in:4\n"
        )
        self.assertEqual(one_way[0].bytes_sent, 0)
        self.assertEqual(one_way[0].bytes_received, 5000)

        # An idle established TCP socket has no bytes_* counters at all in
        # `ss -i`, which still means 0 bytes (not an unsupported socket type).
        idle = nc.parse_ss_output(
            "tcp ESTAB 0 0 127.0.0.1:40000 127.0.0.1:40001 users:((\"app\",pid=1,fd=2))\n"
            "\t cubic cwnd:10\n"
        )
        self.assertEqual(idle[0].bytes_sent, 0)
        self.assertEqual(idle[0].bytes_received, 0)
        # Listeners still have no traffic counters.
        self.assertIsNone(conns[1].bytes_sent)
        self.assertIsNone(conns[2].bytes_received)

    def test_worker_labels_unreadable_root_process_hidden_even_with_comm(self):
        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        conn = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.3.1", "50000"),
            nc.Endpoint("93.184.216.34", "443"), "init(1)",
        )
        details = {
            "pid": 1,
            "comm": "init",
            "exe": "",
            "cwd": "",
            "cmdline": ["/sbin/init"],
            "command": "/sbin/init",
            "user": "root",
            "uid": 0,
        }
        with mock.patch.object(nc, "proc_details_for_label", return_value=details):
            snap = worker._build_snapshot(
                {"outbound": [conn], "in_est": [], "other": [], "in_listen": []},
                now=100.0,
            )
        view = snap.connections[0]
        self.assertEqual(view.app_name, "System process (hidden)")
        self.assertEqual(view.app_path, "")

    def test_worker_computes_live_tx_rx_rates_per_connection(self):
        from gatekeeper.gui import netwatch_model as nm
        from tools.mock_daemon import make_connection

        def make_conn(sent, received):
            return nc.Conn(
                "tcp",
                "ESTAB",
                nc.Endpoint("10.0.3.1", "50000"),
                nc.Endpoint("93.184.216.34", "443"),
                "firefox(4242)",
                bytes_sent=sent,
                bytes_received=received,
            )

        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        first = worker._build_snapshot(
            {"outbound": [make_conn(1000, 500)], "in_est": [], "other": [], "in_listen": []},
            now=100.0,
        )
        view1 = first.connections[0]
        self.assertEqual(view1.tx_bps, 0.0)
        self.assertEqual(view1.rx_bps, 0.0)
        self.assertEqual(view1.tx_total, 1000)
        self.assertEqual(view1.rx_total, 500)
        self.assertTrue(view1.has_traffic_counters)

        second = worker._build_snapshot(
            {
                "outbound": [make_conn(126000, 13500)],
                "in_est": [],
                "other": [],
                "in_listen": [],
            },
            now=101.0,
        )
        view2 = second.connections[0]
        # 125000 more bytes sent and 13000 more received over 1 second.
        self.assertAlmostEqual(view2.tx_bps, 1_000_000.0, places=3)
        self.assertAlmostEqual(view2.rx_bps, 104_000.0, places=3)
        self.assertEqual(view2.tx_total, 126000)
        self.assertEqual(view2.rx_total, 13500)
        from gatekeeper.gui.widgets import connection_speed_texts
        self.assertEqual(
            connection_speed_texts(view2)[:2], ("↑ 1.00 Mb/s", "↓ 104.00 kb/s")
        )

        # Listening sockets have no byte counters -> no fabricated speed.
        listen = nc.Conn(
            "tcp", "LISTEN", nc.Endpoint("127.0.0.1", "8080"),
            nc.Endpoint("0.0.0.0", "*"), "server(9)",
        )
        snap3 = worker._build_snapshot(
            {"outbound": [], "in_est": [], "other": [], "in_listen": [listen]},
            now=102.0,
        )
        view3 = snap3.connections[0]
        self.assertFalse(view3.has_traffic_counters)
        self.assertIsNone(view3.tx_total)
        self.assertEqual(connection_speed_texts(view3)[:2], ("↑ —", "↓ —"))


class GuiRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])
        apply_theme(cls.app)

    def test_masked_details_and_advanced_hide_sensitive_strings(self):
        now = time.time()
        dest = nm.DestinationInfo(
            host="93.184.216.34",
            category="public",
            category_label="",
            whois_state="ok",
            owner="Example Corp",
            country_code="US",
            country="United States",
            asn="AS64500",
            plain="Example Corp — United States",
        )
        view = nm.ConnectionView(
            key=("tcp", "ESTAB", "10.0.0.2", "50000", "93.184.216.34", "443", "x"),
            proto="tcp",
            state="LISTEN",
            local_host="10.0.0.2",
            local_port=50000,
            remote_host="93.184.216.34",
            remote_port=443,
            proc_label="firefox(1)",
            category="inbound_listen",
            direction="Info only",
            is_inbound=True,
            is_listening=True,
            is_loopback=False,
            app_path="/usr/lib/firefox/firefox",
            app_name="Firefox",
            app_description="",
            app_icon_name="firefox",
            process_pid=1,
            process_user="user",
            process_command="firefox https://secret.example/path?token=abc",
            destination=dest,
            service_label="HTTPS",
            service_purpose="TLS-encrypted web/API traffic",
            first_seen=now,
            last_seen=now,
            fields={},
        )
        details = dict(_technical_details_for_view(view, True))
        self.assertEqual(details["Command"], "Hidden details")
        self.assertEqual(details["Remote endpoint"], "Hidden destination")
        self.assertEqual(details["Owner / location"], "Hidden destination")
        self.assertEqual(details["Connection purpose"], "Hidden details")
        self.assertEqual(details["Direction"], "Info only")

        rule = ui_pb2.Rule(
            name="allow-always-list-sub-example-com",
            enabled=True,
            action="allow",
            duration="30s",
            created=1,
        )
        rule.operator.type = "list"
        rule.operator.operand = "list"
        child = rule.operator.list.add()
        child.type = "regexp"
        child.operand = "dest.host"
        child.data = r"^(|.*\.)sub\.example\.com$"
        sentence = masked_rule_sentence(rule, True)
        self.assertIn("hidden destination", sentence.lower())
        self.assertNotIn("example.com", sentence)

        class FakeController:
            mask = True
            rules = [rule]
            snapshot = None
            status = {"config": ""}

        dlg = AdvancedDialog(FakeController(), None)
        name_item = dlg._rules_table.item(0, 0).text()
        duration_item = dlg._rules_table.item(0, 2).text()
        operator_item = dlg._rules_table.item(0, 4).text()
        dlg.close()
        self.assertNotIn("example", name_item.lower())
        self.assertEqual(duration_item, "Temporary")
        self.assertNotIn("30s", duration_item)
        self.assertNotIn("example", operator_item.lower())

    def test_masked_pending_details_do_not_lookup_and_masked_search_hides_rule_name(self):
        class ExplodingResolver:
            def lookup(self, host):
                raise AssertionError(f"privacy mask must not trigger lookup for {host}")

        connection = SimpleNamespace(
            protocol="tcp",
            src_ip="10.0.0.2",
            src_port=51000,
            dst_ip="93.184.216.34",
            dst_host="example.com",
            dst_port=443,
            process_path="/usr/lib/firefox/firefox",
            process_args=["firefox"],
            process_id=42,
            user_id=1000,
        )
        details = dict(
            _technical_details_for_proto(
                connection, SimpleNamespace(resolver=ExplodingResolver()), True
            )
        )
        self.assertEqual(details["Remote endpoint"], "Hidden destination")
        self.assertEqual(details["Website / host name"], "Hidden destination")

        rule = ui_pb2.Rule(
            name="allow-always-list-sub-example-com",
            enabled=True,
            action="allow",
            duration="always",
            created=1,
        )
        page_stub = SimpleNamespace(controller=SimpleNamespace(mask=True))
        parts = PermissionsPage._rule_search_parts(page_stub, rule)
        self.assertNotIn("example", " ".join(parts).lower())

    def test_shared_hosting_suffixes_do_not_overgrant_domain_scope_and_bad_regex_is_safe(self):
        self.assertEqual(base_domain("example.com"), "example.com")
        self.assertEqual(base_domain("www.example.co.uk"), "example.co.uk")
        self.assertEqual(base_domain("myapp.github.io"), "myapp.github.io")
        self.assertEqual(base_domain("www.myapp.github.io"), "www.myapp.github.io")
        self.assertEqual(base_domain("a.b.cafe"), "b.cafe")
        self.assertEqual(base_domain("2001:db8::1"), "2001:db8::1")

        rule = ui_pb2.Rule(name="bad-regex", enabled=True, action="allow", duration="always")
        rule.operator.type = "regexp"
        rule.operator.operand = "dest.host"
        rule.operator.data = "("  # malformed Python/RE2 pattern
        self.assertFalse(
            rule_matches_fields(rule, {"dst_host": "example.com"})
        )

    def test_canonical_app_rule_prefers_newest_enabled(self):
        def make(name, created, enabled=True, action="allow"):
            r = ui_pb2.Rule(
                name=name,
                enabled=enabled,
                action=action,
                duration="always",
                created=created,
            )
            r.operator.type = "simple"
            r.operator.operand = "process.path"
            r.operator.data = "/usr/bin/app"
            return r

        old = make("old", 10, action="allow")
        new = make("new", 20, action="deny")
        disabled = make("disabled", 30, enabled=False)
        picked = GatekeeperController._canonical_app_rule(None, [old, new, disabled])
        self.assertEqual(picked.name, "new")


if __name__ == "__main__":
    unittest.main()
