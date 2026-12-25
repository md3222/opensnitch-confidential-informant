"""Unit tests for Gatekeeper's opt-in automatic allow policy."""

from __future__ import annotations

import os
import stat
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gatekeeper import autopolicy
from gatekeeper.proto_bridge import (
    ACTION_DENY,
    DURATION_ALWAYS,
    ui_pb2,
)
from gatekeeper.rules import build_rule
from tools.mock_daemon import make_connection


def _conn(**overrides):
    base = make_connection("/usr/bin/curl", "example.com")
    conn = ui_pb2.Connection()
    conn.CopyFrom(base)
    for name, value in overrides.items():
        if name == "process_args":
            del conn.process_args[:]
            conn.process_args.extend(list(value))
        else:
            setattr(conn, name, value)
    return conn


class LoopbackDetectionTests(unittest.TestCase):
    def test_loopback_ipv4_ipv6_mapped_and_localhost_aliases(self):
        for ip in (
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
        ):
            with self.subTest(ip=ip):
                self.assertTrue(
                    autopolicy.is_loopback_destination(
                        _conn(dst_ip=ip, dst_host="")
                    )
                )
        # Hostname fallback only when there is no destination IP.
        local = _conn(dst_ip="", dst_host="LOCALHOST.")
        self.assertTrue(autopolicy.is_loopback_destination(local))
        self.assertTrue(
            autopolicy.is_loopback_destination(
                _conn(dst_ip="", dst_host="ip6-localhost")
            )
        )

    def test_remote_unspecified_and_unparseable_destinations_are_not_loopback(self):
        cases = [
            ("93.184.216.34", ""),
            ("10.0.0.1", ""),
            ("0.0.0.0", ""),
            ("::", ""),
            ("fe80::1%eth0", ""),
            ("", "example.com"),
            # A hostname claim of localhost never overrides a non-loopback or
            # malformed destination IP.
            ("93.184.216.34", "localhost"),
            ("not-an-ip", "localhost"),
            ("", ""),
        ]
        for ip, host in cases:
            with self.subTest(ip=ip, host=host):
                self.assertFalse(
                    autopolicy.is_loopback_destination(
                        _conn(dst_ip=ip, dst_host=host)
                    )
                )


class StandardProcessTests(unittest.TestCase):
    @staticmethod
    def _fake_stat(path, mode, uid):
        def fake_stat_fn(_path):
            return SimpleNamespace(st_mode=mode, st_uid=uid)

        return mock.patch.object(autopolicy.os, "stat", side_effect=fake_stat_fn)

    def test_curated_process_requires_trusted_root_owned_nonwritable_file(self):
        conn = _conn(
            process_path="/usr/bin/apt-get",
            process_args=["/usr/bin/apt-get"],
            dst_host="deb.debian.org",
        )
        with self._fake_stat(
            "/usr/bin/apt-get", stat.S_IFREG | 0o755, 0
        ):
            decision = autopolicy.standard_process_reason(conn)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.code, autopolicy.STANDARD_PROCESS)
        self.assertIn("package updates", decision.reason)

        rejected = [
            ("/usr/bin/apt-get", stat.S_IFREG | 0o755, 1000),  # not root
            ("/usr/bin/apt-get", stat.S_IFREG | 0o775, 0),  # group writable
            ("/usr/bin/apt-get", stat.S_IFREG | 0o757, 0),  # world writable
            ("/usr/bin/apt-get", stat.S_IFDIR | 0o755, 0),  # not a file
            ("/tmp/apt-get", stat.S_IFREG | 0o755, 0),  # untrusted dir
            ("/opt/apt-get", stat.S_IFREG | 0o755, 0),  # untrusted dir
        ]
        for path, mode, uid in rejected:
            with self.subTest(path=path, mode=oct(mode), uid=uid):
                conn.process_path = path
                with self._fake_stat(path, mode, uid):
                    self.assertIsNone(
                        autopolicy.standard_process_reason(conn)
                    )

        # A trusted root-owned binary not on the curated list is never auto-allowed.
        curl = _conn(process_path="/usr/bin/curl")
        with self._fake_stat("/usr/bin/curl", stat.S_IFREG | 0o755, 0):
            self.assertIsNone(autopolicy.standard_process_reason(curl))

    def test_exact_system_paths_and_daemons_are_recognized(self):
        with self._fake_stat("/usr/lib/apt/methods/https", stat.S_IFREG | 0o755, 0):
            decision = autopolicy.standard_process_reason(
                _conn(process_path="/usr/lib/apt/methods/https")
            )
        self.assertIsNotNone(decision)
        self.assertIn("APT", decision.reason)

        with self._fake_stat(
            "/usr/lib/systemd/systemd-resolved", stat.S_IFREG | 0o755, 0
        ):
            decision = autopolicy.standard_process_reason(
                _conn(process_path="/usr/lib/systemd/systemd-resolved")
            )
        self.assertIsNotNone(decision)
        self.assertIn("DNS resolver", decision.reason)

        # Missing file or stat failure is never trusted.
        with mock.patch.object(
            autopolicy.os, "stat", side_effect=FileNotFoundError()
        ):
            self.assertIsNone(
                autopolicy.standard_process_reason(
                    _conn(process_path="/usr/bin/apt-get")
                )
            )

    def test_path_checker_injection_is_honored(self):
        conn = _conn(process_path="/usr/bin/dhcpcd")
        seen = []

        def checker(path):
            seen.append(path)
            return path == "/usr/bin/dhcpcd"

        decision = autopolicy.standard_process_reason(conn, path_checker=checker)
        self.assertEqual(seen, ["/usr/bin/dhcpcd"])
        self.assertIsNotNone(decision)
        self.assertIn("DHCP", decision.reason)
        self.assertIsNone(
            autopolicy.standard_process_reason(
                conn, path_checker=lambda _p: False
            )
        )


class LearnedAllowTests(unittest.TestCase):
    def test_exact_key_uses_host_if_present_else_canonical_ip(self):
        a = _conn(process_path="/opt/firefox/firefox-bin", dst_host="Example.COM.", dst_ip="93.184.216.34")
        b = _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.com", dst_ip="93.184.216.35")
        self.assertEqual(
            autopolicy.learned_key_for_connection(a),
            autopolicy.learned_key_for_connection(b),
        )
        entry = autopolicy.learned_entry_for_connection(
            a, app_label="Firefox", added_at=123.0
        )
        self.assertEqual(entry.app_label, "Firefox")
        self.assertEqual(entry.destination, "example.com")
        self.assertEqual(entry.key, ("/opt/firefox/firefox-bin", "example.com", 443, "tcp"))
        restored = autopolicy.LearnedAllow.from_dict(entry.to_dict())
        self.assertEqual(restored, entry)
        self.assertIsNone(autopolicy.LearnedAllow.from_dict({"app_key": ""}))
        self.assertIsNone(autopolicy.LearnedAllow.from_dict("not-a-dict"))

        # Different port, protocol, destination or app is a different key.
        variants = [
            _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.com", dst_port=8443),
            _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.com", protocol="udp"),
            _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.org"),
            _conn(process_path="/usr/bin/curl", dst_host="example.com"),
        ]
        base_key = autopolicy.learned_key_for_connection(a)
        for variant in variants:
            self.assertNotEqual(
                autopolicy.learned_key_for_connection(variant), base_key
            )

        ip_only = _conn(
            process_path="/usr/bin/curl", dst_host="", dst_ip="::ffff:140.82.112.3"
        )
        self.assertEqual(
            autopolicy.learned_key_for_connection(ip_only),
            ("/usr/bin/curl", "140.82.112.3", 443, "tcp"),
        )
        no_dest = _conn(dst_host="", dst_ip="")
        self.assertIsNone(autopolicy.learned_key_for_connection(no_dest))

    def test_interpreter_apps_have_distinct_learning_keys(self):
        first = _conn(
            process_path="/usr/bin/python3",
            process_args=["python3", "/home/user/tool_a.py"],
            dst_host="example.com",
        )
        second = _conn(
            process_path="/usr/bin/python3",
            process_args=["python3", "/home/user/tool_b.py"],
            dst_host="example.com",
        )
        key_a = autopolicy.learned_key_for_connection(first)
        key_b = autopolicy.learned_key_for_connection(second)
        self.assertIsNotNone(key_a)
        self.assertIsNotNone(key_b)
        self.assertNotEqual(key_a, key_b)


class EvaluateConnectionTests(unittest.TestCase):
    def test_disabled_or_no_classes_selected_never_auto_allows(self):
        loop = _conn(process_path="/usr/bin/curl", dst_ip="127.0.0.1", dst_host="")
        self.assertIsNone(autopolicy.evaluate_connection(loop, autopolicy.AutoConfig()))
        self.assertIsNone(
            autopolicy.evaluate_connection(
                loop,
                autopolicy.AutoConfig(
                    enabled=True,
                    allow_loopback=False,
                    allow_standard_processes=False,
                    learn=False,
                ),
            )
        )

    def test_loopback_and_standard_process_decisions(self):
        cfg = autopolicy.AutoConfig(
            enabled=True, allow_loopback=True, allow_standard_processes=True
        )
        loop = _conn(process_path="/usr/bin/curl", dst_ip="::1", dst_host="")
        decision = autopolicy.evaluate_connection(loop, cfg)
        self.assertEqual(decision.code, autopolicy.LOOPBACK)
        self.assertIn("stays on this computer", decision.reason)

        remote = _conn(process_path="/usr/bin/curl", dst_host="example.com")
        self.assertIsNone(autopolicy.evaluate_connection(remote, cfg))

        standard = _conn(
            process_path="/usr/bin/apt-get", dst_host="deb.debian.org"
        )
        decision = autopolicy.evaluate_connection(
            standard, cfg, path_checker=lambda _p: True
        )
        self.assertEqual(decision.code, autopolicy.STANDARD_PROCESS)
        self.assertIsNone(
            autopolicy.evaluate_connection(
                standard,
                autopolicy.AutoConfig(
                    enabled=True,
                    allow_loopback=True,
                    allow_standard_processes=False,
                ),
                path_checker=lambda _p: True,
            )
        )

    def test_learning_matches_only_exact_key_and_requires_learn_flag(self):
        conn = _conn(
            process_path="/opt/firefox/firefox-bin", dst_host="example.com"
        )
        key = autopolicy.learned_key_for_connection(conn)
        cfg = autopolicy.AutoConfig(
            enabled=True,
            allow_loopback=False,
            allow_standard_processes=False,
            learn=True,
        )
        decision = autopolicy.evaluate_connection(
            conn, cfg, learned_keys={key}
        )
        self.assertEqual(decision.code, autopolicy.LEARNED)
        self.assertIn("Learned", decision.reason)

        other = _conn(
            process_path="/opt/firefox/firefox-bin", dst_host="example.org"
        )
        self.assertIsNone(
            autopolicy.evaluate_connection(other, cfg, learned_keys={key})
        )
        # The learn toggle gates applying learned keys.
        self.assertIsNone(
            autopolicy.evaluate_connection(
                conn,
                autopolicy.AutoConfig(
                    enabled=True,
                    allow_loopback=False,
                    allow_standard_processes=False,
                    learn=False,
                ),
                learned_keys={key},
            )
        )

    def test_explicit_block_rule_always_wins(self):
        cfg = autopolicy.AutoConfig(
            enabled=True, allow_loopback=True, allow_standard_processes=True
        )
        loop = _conn(
            process_path="/usr/bin/curl",
            dst_ip="127.0.0.1",
            dst_host="",
            dst_port=8080,
        )
        deny = build_rule(loop, ACTION_DENY, DURATION_ALWAYS, scope="app")
        self.assertIsNone(
            autopolicy.evaluate_connection(loop, cfg, rules=[deny])
        )
        # The rule actually matches the connection, proving the guard path.
        fields = {
            "process_path": "/usr/bin/curl",
            "dst_ip": "127.0.0.1",
            "dst_port": 8080,
            "protocol": "tcp",
        }
        from gatekeeper.rules import permission_for_connection

        _rule, action = permission_for_connection([deny], fields)
        self.assertEqual(action, ACTION_DENY)
        # Without the blocking rule, the same loopback connection qualifies.
        self.assertEqual(
            autopolicy.evaluate_connection(loop, cfg).code, autopolicy.LOOPBACK
        )


if __name__ == "__main__":
    unittest.main()
