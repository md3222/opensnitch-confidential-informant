"""Unit tests for Gatekeeper's opt-in automatic allow policy."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gatekeeper import autopolicy
from gatekeeper.proto_bridge import (
    ACTION_DENY,
    ACTION_REJECT,
    DURATION_ALWAYS,
    OPERAND_IFACE_OUT,
    OPERAND_PROCESS_ENV,
    OPERAND_PROCESS_PATH,
    RULE_TYPE_LIST,
    RULE_TYPE_REGEXP,
    RULE_TYPE_SIMPLE,
    ui_pb2,
)
from gatekeeper.rules import build_rule
from tools.mock_daemon import make_connection


def _conn(**overrides):
    base = make_connection("/usr/bin/curl", "example.com")
    conn = ui_pb2.Connection()
    conn.CopyFrom(base)
    if "process_path" in overrides and "process_args" not in overrides:
        overrides = dict(overrides)
        overrides["process_args"] = [overrides["process_path"]]
    for name, value in overrides.items():
        if name == "process_args":
            del conn.process_args[:]
            conn.process_args.extend(list(value))
        else:
            setattr(conn, name, value)
    return conn


def _rule(
    operator_type: str,
    operand: str,
    data: str,
    *,
    name: str = "deny-rule",
    action: str = ACTION_DENY,
    enabled: bool = True,
    children=None,
):
    rule = ui_pb2.Rule(
        name=name,
        enabled=enabled,
        precedence=False,
        action=action,
        duration=DURATION_ALWAYS,
        created=1,
    )
    if operator_type == RULE_TYPE_LIST:
        rule.operator.type = RULE_TYPE_LIST
        rule.operator.operand = RULE_TYPE_LIST
        for child in children or ():
            nested = rule.operator.list.add()
            if hasattr(child, "operator"):
                nested.CopyFrom(child.operator)
            else:
                nested.CopyFrom(child)
    else:
        rule.operator.type = operator_type
        rule.operator.operand = operand
        rule.operator.data = data
    return rule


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
    def _stat_result(mode, uid):
        return SimpleNamespace(st_mode=mode, st_uid=uid)

    @staticmethod
    @contextmanager
    def _fake_stat(path, mode, uid):
        def fake_stat_fn(_path):
            return SimpleNamespace(st_mode=mode, st_uid=uid)

        with mock.patch.object(
            autopolicy.os, "stat", side_effect=fake_stat_fn
        ), mock.patch.object(
            autopolicy.os.path,
            "realpath",
            side_effect=lambda value: os.path.normpath(str(value)),
        ):
            yield

    def test_curated_process_requires_trusted_root_owned_nonwritable_file(self):
        conn = _conn(
            process_path="/usr/bin/systemd-resolved",
            process_args=["/usr/bin/systemd-resolved"],
            dst_host="example.com",
        )
        with self._fake_stat(
            "/usr/bin/systemd-resolved", stat.S_IFREG | 0o755, 0
        ):
            decision = autopolicy.standard_process_reason(conn)
        self.assertIsNotNone(decision)
        self.assertEqual(decision.code, autopolicy.STANDARD_PROCESS)
        self.assertIn("DNS resolver", decision.reason)

        rejected = [
            ("/usr/bin/systemd-resolved", stat.S_IFREG | 0o755, 1000),  # not root
            ("/usr/bin/systemd-resolved", stat.S_IFREG | 0o775, 0),  # group writable
            ("/usr/bin/systemd-resolved", stat.S_IFREG | 0o757, 0),  # world writable
            (
                "/usr/bin/systemd-resolved",
                stat.S_IFREG | 0o644,
                0,
            ),  # not executable
            ("/usr/bin/systemd-resolved", stat.S_IFDIR | 0o755, 0),  # not a file
            ("/tmp/systemd-resolved", stat.S_IFREG | 0o755, 0),  # untrusted dir
            ("/opt/systemd-resolved", stat.S_IFREG | 0o755, 0),  # untrusted dir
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

    def test_realpath_target_must_remain_under_trusted_prefixes(self):
        with mock.patch.object(
            autopolicy.os.path, "realpath", return_value="/tmp/evil-binary"
        ), mock.patch.object(
            autopolicy.os,
            "stat",
            return_value=self._stat_result(stat.S_IFREG | 0o755, 0),
        ):
            self.assertFalse(
                autopolicy.is_trusted_system_executable(
                    "/usr/bin/systemd-resolved"
                )
            )
        with mock.patch.object(
            autopolicy.os.path,
            "realpath",
            return_value="/usr/lib/systemd/systemd-resolved",
        ), mock.patch.object(
            autopolicy.os,
            "stat",
            return_value=self._stat_result(stat.S_IFREG | 0o755, 0),
        ):
            self.assertTrue(
                autopolicy.is_trusted_system_executable(
                    "/usr/bin/systemd-resolved"
                )
            )

    def test_system_daemons_are_recognized(self):
        for path in (
            "/usr/lib/systemd/systemd-resolved",
            "/usr/lib/systemd/systemd-timesyncd",
            "/usr/lib/systemd/systemd-networkd",
            "/usr/sbin/NetworkManager",
            "/usr/sbin/dhcpcd",
            "/usr/sbin/dhclient",
            "/usr/sbin/udhcpc",
            "/usr/sbin/wpa_supplicant",
            "/usr/sbin/chronyd",
            "/usr/sbin/ntpd",
            "/usr/sbin/avahi-daemon",
            "/usr/sbin/cupsd",
            "/usr/sbin/cups-browsed",
            "/usr/libexec/packagekitd",
            "/usr/lib/snapd/snapd",
            "/usr/libexec/fwupd",
            "/usr/bin/unattended-upgrade",
        ):
            with self.subTest(path=path):
                with self._fake_stat(path, stat.S_IFREG | 0o755, 0):
                    decision = autopolicy.standard_process_reason(
                        _conn(process_path=path)
                    )
                self.assertIsNotNone(decision)
                self.assertEqual(decision.code, autopolicy.STANDARD_PROCESS)

        # Missing file or stat failure is never trusted.
        with mock.patch.object(
            autopolicy.os, "stat", side_effect=FileNotFoundError()
        ), mock.patch.object(
            autopolicy.os.path,
            "realpath",
            side_effect=lambda value: os.path.normpath(str(value)),
        ):
            self.assertIsNone(
                autopolicy.standard_process_reason(
                    _conn(process_path="/usr/bin/systemd-resolved")
                )
            )

    def test_package_managers_and_apt_methods_are_removed_from_auto_trust(self):
        paths = [
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/usr/bin/aptitude",
            "/usr/bin/dnf",
            "/usr/bin/yum",
            "/usr/bin/zypper",
            "/usr/bin/pacman",
            "/usr/bin/flatpak",
            "/usr/libexec/flatpak-system-helper",
            "/usr/lib/apt/methods/http",
            "/usr/lib/apt/methods/https",
            "/usr/lib/apt/methods/ftp",
        ]
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(autopolicy.standard_process_label(path), "")
                with self._fake_stat(path, stat.S_IFREG | 0o755, 0):
                    self.assertIsNone(
                        autopolicy.standard_process_reason(
                            _conn(
                                process_path=path,
                                process_args=[path],
                                dst_host="example.com",
                            ),
                            path_checker=lambda _path: True,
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

    def test_standard_process_rejects_unsafe_invocation_arguments(self):
        attacks = [
            (
                "/usr/sbin/chronyd",
                ["/usr/sbin/chronyd", "-f", "/tmp/evil.conf", "-U", "-x"],
            ),
            ("/usr/sbin/cupsd", ["/usr/sbin/cupsd", "-c", "/tmp/cupsd.conf"]),
            ("/usr/sbin/dhcpcd", ["/usr/sbin/dhcpcd", "-f", "/tmp/dhcpcd.conf"]),
            ("/usr/sbin/avahi-daemon", ["/usr/sbin/avahi-daemon", "-f", "/tmp/avahi.conf"]),
            ("/usr/sbin/chronyd", ["chronyd", "-f", "/tmp/evil.conf"]),
            ("/usr/sbin/chronyd", ["-f", "/tmp/evil.conf"]),
            ("/usr/sbin/cupsd", ["/usr/sbin/cupsd", "-f"]),
            ("/usr/sbin/systemd-resolved", ["/usr/sbin/systemd-resolved", "--unknown"]),
            ("/usr/sbin/chronyd", ["/usr/sbin/chronyd", "/tmp/evil.conf"]),
            ("/usr/sbin/chronyd", ["/tmp/chronyd"]),
            ("/usr/sbin/chronyd", [""]),
        ]
        for path, args in attacks:
            conn = _conn(process_path=path, process_args=args)
            with self.subTest(path=path, args=args):
                self.assertIsNone(
                    autopolicy.standard_process_reason(
                        conn, path_checker=lambda _p: True
                    )
                )

        # No args (with or without argv[0]) is allowed for every daemon.
        for path in (
            "/usr/lib/systemd/systemd-resolved",
            "/usr/sbin/chronyd",
            "/usr/sbin/cupsd",
            "/usr/sbin/avahi-daemon",
            "/usr/sbin/dhcpcd",
        ):
            for args in (None, [], [path], [os.path.basename(path)]):
                if args is None:
                    conn = _conn(process_path=path)
                    conn.process_args[:] = []
                else:
                    conn = _conn(process_path=path, process_args=args)
                with self.subTest(path=path, args=args):
                    self.assertIsNotNone(
                        autopolicy.standard_process_reason(
                            conn, path_checker=lambda _p: True
                        )
                    )

        # Explicit tiny safe allowlists remain allowed.
        for path, args in (
            (
                "/usr/sbin/wpa_supplicant",
                ["/usr/sbin/wpa_supplicant", "-u", "-s"],
            ),
            (
                "/usr/sbin/wpa_supplicant",
                ["wpa_supplicant", "-u", "-s", "-O", "/run/wpa_supplicant"],
            ),
            (
                "/usr/bin/unattended-upgrade",
                ["unattended-upgrade", "--dry-run"],
            ),
        ):
            conn = _conn(process_path=path, process_args=args)
            with self.subTest(path=path, args=args):
                self.assertIsNotNone(
                    autopolicy.standard_process_reason(
                        conn, path_checker=lambda _p: True
                    )
                )

        # Command-only attack arguments are validated too.
        command_conn = SimpleNamespace(
            process_path="/usr/sbin/chronyd",
            process_args=[],
            process_command="/usr/sbin/chronyd -f /tmp/evil.conf -U -x",
        )
        self.assertIsNone(
            autopolicy.standard_process_reason(
                command_conn, path_checker=lambda _p: True
            )
        )
        normalized_command = SimpleNamespace(
            process_path="/usr/sbin/chronyd",
            process_args=[],
            process_command="/usr/sbin/chronyd",
        )
        self.assertIsNotNone(
            autopolicy.standard_process_reason(
                normalized_command, path_checker=lambda _p: True
            )
        )
        mismatched_command = SimpleNamespace(
            process_path="/usr/sbin/chronyd",
            process_args=["/usr/sbin/chronyd"],
            process_command="/usr/sbin/chronyd -f /tmp/evil.conf",
        )
        self.assertIsNone(
            autopolicy.standard_process_reason(
                mismatched_command, path_checker=lambda _p: True
            )
        )


class LearnedAllowTests(unittest.TestCase):
    def test_exact_key_uses_host_if_present_else_canonical_ip(self):
        peer = "unix:///tmp/test.sock"
        a = _conn(process_path="/opt/firefox/firefox-bin", dst_host="Example.COM.", dst_ip="93.184.216.34")
        b = _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.com", dst_ip="93.184.216.35")
        self.assertEqual(
            autopolicy.learned_key_for_connection(a, peer=peer),
            autopolicy.learned_key_for_connection(b, peer=peer),
        )
        entry = autopolicy.learned_entry_for_connection(
            a, app_label="Firefox", added_at=123.0, peer=peer
        )
        self.assertIsNotNone(entry)
        assert entry is not None
        self.assertEqual(entry.app_label, "Firefox")
        self.assertEqual(entry.destination, "example.com")
        self.assertEqual(entry.peer, peer)
        self.assertEqual(
            entry.key,
            ("/opt/firefox/firefox-bin", "example.com", 443, "tcp", peer),
        )
        restored = autopolicy.LearnedAllow.from_dict(entry.to_dict())
        self.assertEqual(restored, entry)
        # Entries without a peer are dropped conservatively.
        self.assertIsNone(autopolicy.learned_entry_for_connection(a))
        self.assertIsNone(autopolicy.LearnedAllow.from_dict({"app_key": ""}))
        self.assertIsNone(autopolicy.LearnedAllow.from_dict("not-a-dict"))

        # Different port, protocol, destination or app is a different key.
        variants = [
            _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.com", dst_port=8443),
            _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.com", protocol="udp"),
            _conn(process_path="/opt/firefox/firefox-bin", dst_host="example.org"),
            _conn(process_path="/usr/bin/curl", dst_host="example.com"),
        ]
        base_key = autopolicy.learned_key_for_connection(a, peer=peer)
        for variant in variants:
            self.assertNotEqual(
                autopolicy.learned_key_for_connection(variant, peer=peer),
                base_key,
            )

        ip_only = _conn(
            process_path="/usr/bin/curl", dst_host="", dst_ip="::ffff:140.82.112.3"
        )
        self.assertEqual(
            autopolicy.learned_key_for_connection(ip_only, peer=peer),
            ("/usr/bin/curl", "140.82.112.3", 443, "tcp", peer),
        )
        no_dest = _conn(dst_host="", dst_ip="")
        self.assertIsNone(autopolicy.learned_key_for_connection(no_dest, peer=peer))

    def test_from_dict_validates_port_protocol_and_destination(self):
        base = {
            "app_key": "/usr/bin/curl",
            "destination": "example.com",
            "port": 443,
            "protocol": "tcp",
            "peer": "unix:///tmp/test.sock",
        }
        self.assertIsNotNone(autopolicy.LearnedAllow.from_dict(base))
        self.assertIsNotNone(
            autopolicy.LearnedAllow.from_dict({**base, "port": 0})
        )
        self.assertIsNotNone(
            autopolicy.LearnedAllow.from_dict({**base, "port": 65535})
        )
        self.assertIsNotNone(
            autopolicy.LearnedAllow.from_dict({**base, "protocol": ""})
        )
        self.assertEqual(
            autopolicy.LearnedAllow.from_dict(
                {**base, "protocol": "TCP"}
            ).protocol,
            "tcp",
        )
        bad = [
            {**base, "app_key": ""},
            {**base, "destination": ""},
            {**base, "port": -1},
            {**base, "port": 65536},
            {**base, "port": "not-a-port"},
            {**base, "port": True},
            {**base, "port": 1.5},
            {**base, "protocol": "tcp/udp"},
            {**base, "protocol": "tcp udp"},
            {**base, "protocol": "x" * 17},
            {key: value for key, value in base.items() if key != "peer"},
            {**base, "peer": ""},
            {**base, "peer": "line\nbreak"},
            {**base, "peer": "x" * 257},
        ]
        for raw in bad:
            with self.subTest(raw=raw):
                self.assertIsNone(autopolicy.LearnedAllow.from_dict(raw))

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

    def test_shells_python_node_java_scripts_do_not_collide(self):
        with tempfile.TemporaryDirectory() as tmp:
            dir_a = os.path.join(tmp, "app-a")
            dir_b = os.path.join(tmp, "app-b")
            os.mkdir(dir_a)
            os.mkdir(dir_b)
            script_a = autopolicy.os.path.realpath(os.path.join(dir_a, "run.sh"))
            script_b = autopolicy.os.path.realpath(os.path.join(dir_b, "run.sh"))

            def py(args, path="/usr/bin/python3"):
                return _conn(process_path=path, process_args=args, dst_host="example.com")

            bash_a = py(["bash", script_a], "/bin/bash")
            bash_b = py(["bash", script_b], "/bin/bash")
            bash_c1 = py(["bash", "-c", "curl https://a.example"], "/bin/bash")
            bash_c2 = py(["bash", "-c", "curl https://b.example"], "/bin/bash")
            sh_script = py(["sh", script_a], "/bin/sh")

            keys = [
                autopolicy.learned_key_for_connection(c)
                for c in (bash_a, bash_b, bash_c1, bash_c2, sh_script)
            ]
            self.assertTrue(all(k is not None for k in keys))
            self.assertEqual(len(set(keys)), len(keys))

            py_c1 = py(["python3", "-c", "print('a')"])
            py_c2 = py(["python3", "-c", "print('b')"])
            py_stdin_dash = py(["python3", "-"])
            py_stdin_none = py(["python3"])
            py_stdin_m_stdin = py(["python3", "-m"])
            py_mod_a = py(["python3", "-m", "pkg.mod_a"])
            py_mod_b = py(["python3", "-m", "pkg.mod_b"])
            py_script_a = py(["python3", os.path.join(dir_a, "same.py")])
            py_script_b = py(["python3", os.path.join(dir_b, "same.py")])
            keys = [
                autopolicy.learned_key_for_connection(c)
                for c in (
                    py_c1,
                    py_c2,
                    py_mod_a,
                    py_mod_b,
                    py_script_a,
                    py_script_b,
                )
            ]
            self.assertTrue(all(k is not None for k in keys))
            self.assertEqual(len(set(keys)), len(keys))
            # stdin/interactive Python cannot be identified safely: never learn.
            for conn in (
                py_stdin_dash,
                py_stdin_none,
                py_stdin_m_stdin,
                py(["python3", "relative-script.py"]),
            ):
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn)
                )

            node_inline_a = py(["node", "-e", "console.log('a')"], "/usr/bin/node")
            node_inline_b = py(["node", "-e", "console.log('b')"], "/usr/bin/node")
            node_script_a = py(["node", os.path.join(dir_a, "same.js")], "/usr/bin/node")
            node_script_b = py(["node", os.path.join(dir_b, "same.js")], "/usr/bin/node")
            node_stdin = py(["node", "-"], "/usr/bin/node")
            keys = [
                autopolicy.learned_key_for_connection(c)
                for c in (
                    node_inline_a,
                    node_inline_b,
                    node_script_a,
                    node_script_b,
                )
            ]
            self.assertTrue(all(k is not None for k in keys))
            self.assertEqual(len(set(keys)), len(keys))
            self.assertIsNone(autopolicy.learned_key_for_connection(node_stdin))

            java_a = py(
                [
                    "java",
                    "-cp",
                    "/opt/lib/dep.jar",
                    "com.example.Alpha",
                ],
                "/usr/bin/java",
            )
            java_b = py(
                [
                    "java",
                    "-cp",
                    "/opt/lib/dep.jar",
                    "com.example.Beta",
                ],
                "/usr/bin/java",
            )
            java_cp_a = py(
                ["java", "-cp", "/opt/a.jar", "com.example.Main"],
                "/usr/bin/java",
            )
            java_cp_b = py(
                ["java", "-cp", "/opt/b.jar", "com.example.Main"],
                "/usr/bin/java",
            )
            java_jar_a = py(
                ["java", "-jar", os.path.join(dir_a, "tool.jar")],
                "/usr/bin/java",
            )
            java_jar_b = py(
                ["java", "-jar", os.path.join(dir_b, "tool.jar")],
                "/usr/bin/java",
            )
            keys = [
                autopolicy.learned_key_for_connection(c)
                for c in (java_a, java_b, java_cp_a, java_cp_b, java_jar_a, java_jar_b)
            ]
            self.assertTrue(all(k is not None for k in keys))
            self.assertEqual(len(set(keys)), len(keys))
            for conn in (
                py(["java", "-jar", "relative.jar"], "/usr/bin/java"),
                py(["java", "-version"], "/usr/bin/java"),
                py(["java", "@args.txt"], "/usr/bin/java"),
            ):
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn)
                )

    def test_remote_access_tools_are_never_learnable(self):
        peer = "unix:///tmp/test.sock"
        for path in ("/usr/bin/ssh", "/usr/sbin/sshd", "/usr/bin/kdeconnectd", "/usr/bin/adb"):
            conn = _conn(process_path=path, dst_host="example.com")
            with self.subTest(path=path):
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn, peer=peer)
                )
                self.assertIsNone(
                    autopolicy.learned_entry_for_connection(conn, peer=peer)
                )

    def test_expanded_remote_access_names_are_never_learnable(self):
        peer = "unix:///tmp/test.sock"
        cfg = autopolicy.AutoConfig(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
            learn=True,
        )
        names = (
            "scp",
            "sftp",
            "sshfs",
            "mosh",
            "rustdesk",
            "vncviewer",
            "krdc",
            "remmina",
            "xfreerdp",
            "telnet",
        )
        for name in names:
            path = f"/usr/bin/{name}"
            conn = _conn(
                process_path=path,
                process_args=[path, "example.com"],
                dst_host="example.com",
            )
            with self.subTest(name=name):
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn, peer=peer)
                )
                self.assertIsNone(
                    autopolicy.evaluate_connection(conn, cfg, peer=peer)
                )

    def test_remote_access_symlink_and_path_empty_command_tokens(self):
        peer = "unix:///tmp/test.sock"
        cfg = autopolicy.AutoConfig(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
            learn=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            link = os.path.join(tmp, "harmless-looking")
            os.symlink("/usr/bin/ssh", link)
            conn = _conn(
                process_path="",
                process_args=[link, "user@127.0.0.1"],
                dst_ip="127.0.0.1",
                dst_host="",
                dst_port=22,
            )
            self.assertIsNone(
                autopolicy.learned_key_for_connection(conn, peer=peer)
            )
            self.assertIsNone(autopolicy.evaluate_connection(conn, cfg, peer=peer))
            command_conn = SimpleNamespace(
                process_path="",
                process_args=[],
                process_command=f"{link} user@127.0.0.1",
                dst_ip="127.0.0.1",
                dst_host="",
                dst_port=22,
                protocol="tcp",
            )
            self.assertIsNone(
                autopolicy.learned_key_for_connection(command_conn, peer=peer)
            )
            self.assertIsNone(
                autopolicy.evaluate_connection(command_conn, cfg, peer=peer)
            )

    def test_wrapper_launchers_inspecting_remote_tools(self):
        peer = "unix:///tmp/test.sock"
        cfg = autopolicy.AutoConfig(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
            learn=True,
        )
        cases = [
            ("/usr/bin/env", ["/usr/bin/env", "ssh", "user@host"]),
            ("/bin/env", ["env", "scp", "file", "host:"]),
            ("/usr/bin/nohup", ["nohup", "ssh", "user@host"]),
            ("/usr/bin/setsid", ["setsid", "sftp", "host"]),
            ("/usr/bin/timeout", ["timeout", "10", "ssh", "user@host"]),
            ("/usr/bin/sudo", ["sudo", "-u", "root", "ssh", "user@host"]),
            ("/usr/bin/sudo", ["sudo", "-Eu", "root", "ssh", "user@host"]),
            (
                "/usr/bin/env",
                [
                    "env",
                    "timeout",
                    "5",
                    "sudo",
                    "-u",
                    "root",
                    "scp",
                    "file",
                    "host:",
                ],
            ),
            ("/bin/bash", ["bash", "-c", "ssh user@host"]),
        ]
        for path, args in cases:
            conn = _conn(
                process_path=path,
                process_args=args,
                dst_ip="127.0.0.1",
                dst_host="",
                dst_port=22,
            )
            with self.subTest(path=path, args=args):
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn, peer=peer)
                )
                self.assertIsNone(
                    autopolicy.evaluate_connection(conn, cfg, peer=peer)
                )
        # Path-less argv with a wrapper launcher is detected too.
        wrapper_conn = _conn(
            process_path="",
            process_args=["/usr/bin/env", "ssh", "user@host"],
            dst_host="example.com",
        )
        self.assertIsNone(
            autopolicy.learned_key_for_connection(wrapper_conn, peer=peer)
        )
        self.assertIsNone(
            autopolicy.evaluate_connection(wrapper_conn, cfg, peer=peer)
        )

    def test_wrapper_and_shell_remote_bypass_probes_are_blocked(self):
        peer = "unix:///tmp/test.sock"
        cfg = autopolicy.AutoConfig(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
            learn=True,
        )
        cases = [
            ("/usr/bin/env", ["env", "-S'ssh host'"]),
            ("/usr/bin/env", ["env", "-Sssh", "host"]),
            ("/usr/bin/env", ["env", "-S", "-i ssh host"]),
            ("/usr/bin/env", ["env", "-S", "FOO=1 ssh host"]),
            (
                "/usr/bin/sudo",
                ["sudo", "-a", "passwd", "ssh", "host"],
            ),
            (
                "/usr/bin/sudo",
                ["sudo", "-c", "class", "ssh", "host"],
            ),
            ("/usr/bin/su", ["su", "--session-command", "ssh host"]),
            ("/bin/bash", ["bash", "-c", "--", "ssh host"]),
            ("/bin/bash", ["bash", "-c", "true; ssh host"]),
            ("/bin/bash", ["bash", "-c", "true && ssh host"]),
            ("/bin/bash", ["bash", "-c", "FOO=1 ssh host"]),
            ("/bin/bash", ["bash", "-c", "exec ssh host"]),
            ("/bin/bash", ["bash", "-c", "echo x | ssh host"]),
            ("/bin/bash", ["bash", "-O", "extglob", "-c", "ssh host"]),
            ("/bin/bash", ["bash", "+O", "extglob", "-c", "ssh host"]),
            ("/bin/bash", ["bash", "-co", "pipefail", "ssh host"]),
            ("/bin/sh", ["sh", "-c", "2>/dev/null ssh host"]),
            ("/bin/sh", ["sh", "-c", "true; 2>/dev/null ssh host"]),
            ("/usr/bin/time", ["time", "-f", "%e", "ssh", "host"]),
            ("/usr/bin/strace", ["strace", "-f", "ssh", "host"]),
            ("/usr/bin/flock", ["flock", "/tmp/lock", "ssh", "host"]),
            ("/usr/bin/taskset", ["taskset", "-c", "0", "ssh", "host"]),
            ("/usr/bin/watch", ["watch", "-n", "1", "ssh", "host"]),
        ]
        for path, args in cases:
            conn = _conn(
                process_path=path,
                process_args=args,
                dst_ip="127.0.0.1",
                dst_host="",
                dst_port=22,
                protocol="tcp",
            )
            with self.subTest(path=path, args=args):
                self.assertTrue(
                    autopolicy._is_remote_access_connection(conn)
                )
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn, peer=peer)
                )
                self.assertIsNone(
                    autopolicy.evaluate_connection(conn, cfg, peer=peer)
                )

        command_conn = SimpleNamespace(
            process_path="",
            process_args=[],
            process_command="bash -c 'true; ssh host'",
            dst_ip="127.0.0.1",
            dst_host="",
            dst_port=22,
            protocol="tcp",
        )
        self.assertTrue(autopolicy._is_remote_access_connection(command_conn))
        self.assertIsNone(
            autopolicy.learned_key_for_connection(command_conn, peer=peer)
        )
        self.assertIsNone(
            autopolicy.evaluate_connection(command_conn, cfg, peer=peer)
        )
        # Benign compound inline shells remain ordinary learnable commands.
        benign = _conn(
            process_path="/bin/bash",
            process_args=["bash", "-c", "true; curl https://example.com"],
            dst_host="example.com",
        )
        self.assertFalse(
            autopolicy._is_remote_access_connection(benign)
        )
        self.assertIsNotNone(
            autopolicy.learned_key_for_connection(benign, peer=peer)
        )

    def test_generic_launchers_are_not_learnable(self):
        peer = "unix:///tmp/test.sock"
        cases = [
            ("/usr/bin/env", ["env", "curl", "https://example.com"]),
            ("/usr/bin/nohup", ["nohup", "curl", "https://example.com"]),
            ("/usr/bin/setsid", ["setsid", "curl", "https://example.com"]),
            ("/usr/bin/timeout", ["timeout", "10", "curl", "https://example.com"]),
            ("/usr/bin/sudo", ["sudo", "-u", "bob", "curl", "https://example.com"]),
            ("/usr/bin/su", ["su", "-c", "curl https://example.com"]),
            ("/usr/bin/xargs", ["xargs", "curl"]),
            (
                "/usr/bin/strace",
                ["strace", "-f", "curl", "https://example.com"],
            ),
            (
                "/usr/bin/flock",
                ["flock", "/tmp/lock", "curl", "https://example.com"],
            ),
            (
                "/usr/bin/taskset",
                ["taskset", "-c", "0", "curl", "https://example.com"],
            ),
            (
                "/usr/bin/watch",
                ["watch", "-n", "1", "curl", "https://example.com"],
            ),
        ]
        for path, args in cases:
            conn = _conn(
                process_path=path, process_args=args, dst_host="example.com"
            )
            with self.subTest(path=path, args=args):
                self.assertIsNone(
                    autopolicy.learned_key_for_connection(conn, peer=peer)
                )
                self.assertIsNone(
                    autopolicy.learned_entry_for_connection(conn, peer=peer)
                )
        # A concrete app remains learnable.
        normal = _conn(process_path="/usr/bin/curl", dst_host="example.com")
        self.assertIsNotNone(
            autopolicy.learned_key_for_connection(normal, peer=peer)
        )

    def test_learning_keys_are_peer_scoped(self):
        conn = _conn(
            process_path="/opt/firefox/firefox-bin", dst_host="example.com"
        )
        peer_a = "unix:///tmp/peer-a.sock"
        peer_b = "ipv4:10.0.0.2:5555"
        key_a = autopolicy.learned_key_for_connection(conn, peer=peer_a)
        key_b = autopolicy.learned_key_for_connection(conn, peer=peer_b)
        self.assertIsNotNone(key_a)
        self.assertIsNotNone(key_b)
        self.assertNotEqual(key_a, key_b)
        entry = autopolicy.learned_entry_for_connection(
            conn, app_label="Firefox", peer=peer_a
        )
        self.assertIsNotNone(entry)
        cfg = autopolicy.AutoConfig(enabled=True, learn=True)
        decision = autopolicy.evaluate_connection(
            conn, cfg, learned_keys={entry.key}, peer=peer_a
        )
        self.assertIsNotNone(decision)
        self.assertEqual(decision.code, autopolicy.LEARNED)
        self.assertIsNone(
            autopolicy.evaluate_connection(
                conn, cfg, learned_keys={entry.key}, peer=peer_b
            )
        )


class EvaluateConnectionTests(unittest.TestCase):
    def test_disabled_or_no_classes_selected_never_auto_allows(self):
        loop = _conn(process_path="/usr/bin/curl", dst_ip="127.0.0.1", dst_host="")
        self.assertIsNone(autopolicy.evaluate_connection(loop, autopolicy.AutoConfig()))
        # Master enabled alone must not silently enable any class.
        enabled_only = autopolicy.AutoConfig(enabled=True)
        self.assertFalse(enabled_only.allow_loopback)
        self.assertFalse(enabled_only.allow_standard_processes)
        self.assertFalse(enabled_only.learn)
        self.assertIsNone(autopolicy.evaluate_connection(loop, enabled_only))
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
            process_path="/usr/bin/systemd-resolved", dst_host="example.com"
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
        # Package-manager CLIs are no longer auto-trusted even if executable.
        for path in ("/usr/bin/apt-get", "/usr/lib/apt/methods/https"):
            conn = _conn(process_path=path, dst_host="deb.debian.org")
            self.assertIsNone(
                autopolicy.evaluate_connection(
                    conn, cfg, path_checker=lambda _p: True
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

    def test_remote_access_tools_never_get_any_auto_decision(self):
        cfg = autopolicy.AutoConfig(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
            learn=True,
        )
        learned_keys = {
            ("/usr/bin/ssh", "127.0.0.1", 22, "tcp"),
            ("/usr/bin/kdeconnectd", "127.0.0.1", 1716, "tcp"),
        }
        for path, port in (
            ("/usr/bin/ssh", 22),
            ("/usr/bin/kdeconnectd", 1716),
            ("/usr/bin/adb", 5037),
        ):
            conn = _conn(
                process_path=path,
                process_args=[path],
                dst_ip="127.0.0.1",
                dst_host="",
                dst_port=port,
            )
            with self.subTest(path=path):
                self.assertIsNone(
                    autopolicy.evaluate_connection(
                        conn,
                        cfg,
                        learned_keys=learned_keys,
                        path_checker=lambda _p: True,
                    )
                )
                # Even an explicitly spoofed learned key cannot override the
                # remote-access exclusion.
                key = (path, "127.0.0.1", port, "tcp")
                self.assertIsNone(
                    autopolicy.evaluate_connection(
                        conn, cfg, learned_keys={key}
                    )
                )
        # A shell script that happens to be named "ssh" is not itself the
        # remote-access tool: only the executable identity is checked.
        script_conn = _conn(
            process_path="/bin/bash",
            process_args=["bash", "/tmp/ssh"],
            dst_ip="127.0.0.1",
            dst_host="",
            dst_port=8080,
        )
        self.assertEqual(
            autopolicy.evaluate_connection(script_conn, cfg).code,
            autopolicy.LOOPBACK,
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

        _matched, action = permission_for_connection([deny], fields)
        self.assertEqual(action, ACTION_DENY)
        # Without the blocking rule, the same loopback connection qualifies.
        self.assertEqual(
            autopolicy.evaluate_connection(loop, cfg).code, autopolicy.LOOPBACK
        )
        # A non-matching block rule does not block the auto decision.
        other_deny = _rule(
            RULE_TYPE_SIMPLE,
            OPERAND_PROCESS_PATH,
            "/usr/bin/otherapp",
            name="deny-other",
        )
        self.assertEqual(
            autopolicy.evaluate_connection(
                loop, cfg, rules=[other_deny]
            ).code,
            autopolicy.LOOPBACK,
        )

    def test_uncertain_or_unsafe_block_rules_fail_closed(self):
        cfg = autopolicy.AutoConfig(
            enabled=True, allow_loopback=True, allow_standard_processes=True
        )
        loop = _conn(
            process_path="/usr/bin/curl",
            dst_ip="127.0.0.1",
            dst_host="",
            dst_port=8080,
        )
        uncertain_rules = [
            _rule(
                RULE_TYPE_SIMPLE,
                OPERAND_IFACE_OUT,
                "eth0",
                name="deny-iface",
            ),
            _rule(
                RULE_TYPE_SIMPLE,
                OPERAND_PROCESS_ENV,
                "PATH=/usr/bin",
                name="deny-env",
            ),
            _rule(
                RULE_TYPE_REGEXP,
                OPERAND_PROCESS_PATH,
                "^(a+)+$",
                name="deny-unsafe-regex",
            ),
            _rule(
                RULE_TYPE_REGEXP,
                OPERAND_PROCESS_PATH,
                "(",
                name="deny-invalid-regex",
            ),
            _rule(
                RULE_TYPE_REGEXP,
                OPERAND_PROCESS_PATH,
                r"(?=curl)",
                name="deny-lookahead-regex",
            ),
            _rule(
                RULE_TYPE_LIST,
                "",
                "",
                name="deny-list-uncertain",
                children=[
                    _rule(
                        RULE_TYPE_SIMPLE,
                        OPERAND_IFACE_OUT,
                        "eth0",
                        name="child",
                    ),
                    _rule(
                        RULE_TYPE_SIMPLE,
                        OPERAND_PROCESS_PATH,
                        "/usr/bin/other",
                        name="child2",
                    ),
                ],
            ),
        ]
        for deny in uncertain_rules:
            with self.subTest(rule=deny.name):
                self.assertIsNone(
                    autopolicy.evaluate_connection(loop, cfg, rules=[deny])
                )
        # REJECT rules fail closed the same way as DENY rules.
        reject_uncertain = _rule(
            RULE_TYPE_SIMPLE,
            OPERAND_IFACE_OUT,
            "eth0",
            name="reject-iface",
            action=ACTION_REJECT,
        )
        self.assertIsNone(
            autopolicy.evaluate_connection(loop, cfg, rules=[reject_uncertain])
        )
        # Disabled uncertain deny rules are ignored.
        disabled = _rule(
            RULE_TYPE_SIMPLE,
            OPERAND_IFACE_OUT,
            "eth0",
            name="disabled-deny",
            enabled=False,
        )
        self.assertEqual(
            autopolicy.evaluate_connection(loop, cfg, rules=[disabled]).code,
            autopolicy.LOOPBACK,
        )


if __name__ == "__main__":
    unittest.main()
