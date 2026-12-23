"""Unit tests for gatekeeper.netcommon (stdlib unittest only)."""

from __future__ import annotations

import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from gatekeeper import netcommon as nc


class ClassifyHostTests(unittest.TestCase):
    def test_categories(self):
        cases = {
            "127.0.0.1": ("loopback", "loopback (this machine)"),
            "::1": ("loopback", "loopback (this machine)"),
            "::ffff:127.0.0.1": ("loopback", "loopback (this machine)"),
            "10.0.0.5": ("private", "private LAN/tether"),
            "192.168.1.20": ("private", "private LAN/tether"),
            "172.16.4.2": ("private", "private LAN/tether"),
            "169.254.1.2": ("link-local", "link-local (LAN/phone)"),
            "224.0.0.1": ("multicast", "multicast"),
            "*": ("wildcard", "all interfaces"),
            "0.0.0.0": ("wildcard", "all interfaces"),
            "::": ("wildcard", "all interfaces"),
            "?": ("unknown", "unknown"),
            "example.com": ("name", "example.com"),
            "8.8.8.8": (None, ""),
            "[2001:4860:4860::8888]": (None, ""),
        }
        for host, expected in cases.items():
            with self.subTest(host=host):
                self.assertEqual(nc.classify_host(host), expected)
                self.assertEqual(nc.is_public_host(host), expected[0] is None)

    def test_primary_host(self):
        listen = nc.Conn(
            "tcp", "LISTEN", nc.Endpoint("127.0.0.1", "8080"),
            nc.Endpoint("0.0.0.0", "*"), "web(1)",
        )
        self.assertEqual(nc.primary_host(listen), "127.0.0.1")
        out = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "40000"),
            nc.Endpoint("1.1.1.1", "443"), "app(1)",
        )
        self.assertEqual(nc.primary_host(out), "1.1.1.1")
        wildcard_remote = nc.Conn(
            "udp", "UNCONN", nc.Endpoint("10.0.0.2", "5353"),
            nc.Endpoint("0.0.0.0", "*"), "mdns(1)",
        )
        self.assertEqual(nc.primary_host(wildcard_remote), "10.0.0.2")


class PortAndServiceTests(unittest.TestCase):
    def test_port_service(self):
        self.assertEqual(nc.port_service("tcp", "443")[0], "known")
        self.assertEqual(nc.port_service("tcp", "443")[1], "HTTPS")
        self.assertEqual(nc.port_service("udp", "443")[1], "QUIC")
        self.assertEqual(nc.port_service("tcp", "*"), ("none", "*", "any port / no peer"))
        self.assertEqual(nc.port_service("tcp", "65000")[0], "ephemeral")
        self.assertEqual(nc.port_service("tcp", "9999")[0], "custom")

    def test_conn_service(self):
        https = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "45000"),
            nc.Endpoint("1.1.1.1", "443"), "firefox-bin(10)",
        )
        label, purpose = nc.conn_service(https)
        self.assertEqual(label, "HTTPS")
        self.assertIn("TLS", purpose)

        loopback = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("127.0.0.1", "45000"),
            nc.Endpoint("127.0.0.1", "443"), "curl(11)",
        )
        self.assertEqual(nc.conn_service(loopback)[0], "HTTPS (loopback)")

        adb_listen = nc.Conn(
            "tcp", "LISTEN", nc.Endpoint("127.0.0.1", "41234"),
            nc.Endpoint("0.0.0.0", "*"), "adb(34615)",
        )
        self.assertEqual(nc.conn_service(adb_listen), ("ADB", nc.PORT_INFO[5037][1]))

        p2p = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "50000"),
            nc.Endpoint("10.0.0.3", "50001"), "app(12)",
        )
        self.assertEqual(nc.conn_service(p2p)[0], "ephemeral P2P")

        loop_ipc = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("127.0.0.1", "50000"),
            nc.Endpoint("127.0.0.1", "50001"), "app(12)",
        )
        self.assertEqual(nc.conn_service(loop_ipc)[0], "loopback IPC")


class GroupingTests(unittest.TestCase):
    def test_group_connections(self):
        listen_http = nc.Conn(
            "tcp", "LISTEN", nc.Endpoint("127.0.0.1", "8080"),
            nc.Endpoint("0.0.0.0", "*"), "web(10)",
        )
        listen_ssh = nc.Conn(
            "tcp", "LISTEN", nc.Endpoint("0.0.0.0", "22"),
            nc.Endpoint("0.0.0.0", "*"), "sshd(2)",
        )
        incoming = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("127.0.0.1", "8080"),
            nc.Endpoint("10.0.0.5", "44444"), "web(10)",
        )
        out_alpha = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.3", "45001"),
            nc.Endpoint("8.8.8.8", "53"), "alpha(3)",
        )
        out_beta = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.3", "45000"),
            nc.Endpoint("1.1.1.1", "443"), "beta(4)",
        )
        out_unknown = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.3", "45002"),
            nc.Endpoint("2.2.2.2", "80"), nc.UNKNOWN_PROC,
        )
        time_wait = nc.Conn(
            "tcp", "TIME-WAIT", nc.Endpoint("10.0.0.3", "45003"),
            nc.Endpoint("9.9.9.9", "443"), "alpha(3)",
        )
        closed = nc.Conn(
            "tcp", "CLOSE", nc.Endpoint("10.0.0.3", "45004"),
            nc.Endpoint("9.9.9.9", "443"), "alpha(3)",
        )
        udp_unconn = nc.Conn(
            "udp", "UNCONN", nc.Endpoint("0.0.0.0", "5353"),
            nc.Endpoint("0.0.0.0", "*"), "mdns(5)",
        )
        udp_estab = nc.Conn(
            "udp", "ESTAB", nc.Endpoint("10.0.0.3", "5000"),
            nc.Endpoint("8.8.8.8", "53"), "alpha(3)",
        )
        conns = [
            out_unknown, udp_estab, listen_http, time_wait, incoming,
            out_beta, closed, listen_ssh, udp_unconn, out_alpha,
        ]
        groups = nc.group_connections(conns)
        self.assertEqual(set(groups), {"in_listen", "in_est", "outbound", "other"})
        self.assertEqual(groups["in_listen"], [listen_ssh, listen_http])
        self.assertEqual(groups["in_est"], [incoming])
        self.assertEqual(groups["outbound"], [out_alpha, out_beta, out_unknown])
        self.assertEqual(groups["other"], [udp_unconn, udp_estab])
        self.assertNotIn(time_wait, groups["outbound"])
        self.assertNotIn(closed, groups["outbound"])

    def test_proc_label_helpers(self):
        field = '("firefox-bin",pid=40165,fd=12) ("firefox-bin",pid=40166,fd=13) ("curl",pid=99,fd=4)'
        self.assertEqual(
            nc.parse_proc_label(field), "firefox-bin(40165)x2,curl(99)"
        )
        self.assertEqual(nc.parse_proc_label(""), nc.UNKNOWN_PROC)
        # Repeated FDs for the same PID must collapse to one plain process.
        repeated = (
            '("python3",pid=123,fd=3) ("python3",pid=123,fd=4)'
        )
        self.assertEqual(nc.parse_proc_label(repeated), "python3(123)")
        self.assertEqual(
            nc.parse_proc_label_pids(nc.parse_proc_label(repeated)),
            [("python3", 123)],
        )
        self.assertEqual(
            nc.parse_proc_label_pids("firefox-bin(40165),firefox-bin(40166)"),
            [("firefox-bin", 40165), ("firefox-bin", 40166)],
        )
        self.assertEqual(nc.parse_proc_label_pids("firefox-binx2"), [])
        self.assertEqual(nc.parse_proc_label_pids("?"), [])


class FormattingTests(unittest.TestCase):
    def test_mask_helpers(self):
        self.assertEqual(nc.mask_host("1.2.3.4"), "x.x.x.x")
        self.assertEqual(nc.mask_host("[2001:db8::1]"), "[x:x:x:x]")
        self.assertEqual(nc.mask_host("0.0.0.0"), "*")
        self.assertEqual(nc.mask_host("example.com"), "x.x.x.x")
        self.assertEqual(nc.mask_host("localhost"), "<masked>")
        ep = nc.Endpoint("1.2.3.4", "443")
        self.assertEqual(nc.fmt_endpoint(ep, False), "1.2.3.4:443")
        self.assertEqual(nc.fmt_endpoint(ep, True), "x.x.x.x:***")
        self.assertEqual(nc.fmt_endpoint(nc.Endpoint("*", "*"), True), "*:*")
        self.assertEqual(nc.fmt_endpoint(nc.Endpoint("*", "80"), True), "*:***")

    def test_rates_bytes_fit_and_whois(self):
        self.assertEqual(nc.fmt_rate(0), "0 b/s")
        self.assertEqual(nc.fmt_rate(1500), "1.50 kb/s")
        self.assertEqual(nc.fmt_bytes(0), "0 B")
        self.assertEqual(nc.fmt_bytes(1024), "1.00 KiB")
        self.assertEqual(nc.fit("abcdef", 4), "abc~")
        self.assertEqual(nc.fit("ab", 4), "ab  ")
        sample = (
            "OrgName:      Example Org\n"
            "Country:      us\n"
            "OriginAS:     AS64500\n"
        )
        self.assertEqual(nc.parse_whois(sample), "Example Org [US] AS64500")


class ProcDetailsTests(unittest.TestCase):
    def test_proc_details_current_process(self):
        pid = os.getpid()
        details = nc.proc_details(pid)
        self.assertEqual(
            set(details),
            {"pid", "comm", "exe", "cmdline", "command", "cwd", "uid", "user"},
        )
        self.assertEqual(details["pid"], pid)
        self.assertTrue(details["comm"])
        self.assertTrue(details["exe"])
        self.assertIsInstance(details["cmdline"], list)
        self.assertTrue(details["cmdline"])
        self.assertEqual(details["command"], " ".join(details["cmdline"]))
        self.assertEqual(
            os.path.realpath(details["cwd"]), os.path.realpath(os.getcwd())
        )
        self.assertEqual(details["uid"], os.getuid())
        self.assertEqual(details["user"], pwd.getpwuid(os.getuid()).pw_name)

    def test_proc_details_for_label_and_missing(self):
        pid = os.getpid()
        details = nc.proc_details_for_label(f"python3({pid})")
        self.assertIsNotNone(details)
        self.assertEqual(details["pid"], pid)
        self.assertIsNone(nc.proc_details_for_label("?"))
        self.assertIsNone(nc.proc_details_for_label("no-pid-here"))

        missing = nc.proc_details(99999999)
        self.assertEqual(missing["pid"], 99999999)
        self.assertEqual(missing["comm"], "")
        self.assertEqual(missing["exe"], "")
        self.assertEqual(missing["cmdline"], [])
        self.assertEqual(missing["cwd"], "")
        self.assertIsNone(missing["uid"])
        self.assertEqual(missing["user"], "")

        # PID 1 may be unreadable/root-owned; must never raise PermissionError.
        root = nc.proc_details(1)
        self.assertEqual(root["pid"], 1)
        self.assertIsInstance(root["exe"], str)
        self.assertIsInstance(root["cmdline"], list)


class PtrResolverTests(unittest.TestCase):
    def test_local_and_private_are_immediate_without_workers(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"XDG_CACHE_HOME": tmp}
        ):
            resolver = nc.PtrResolver(enabled=True)
            self.assertEqual(resolver.cache_path, os.path.join(tmp, "netwatch", "ptr.json"))
            self.assertEqual(resolver.lookup("127.0.0.1"), ("local", "loopback (this machine)"))
            self.assertEqual(resolver.lookup("::1"), ("local", "loopback (this machine)"))
            self.assertEqual(resolver.lookup("10.0.0.5"), ("local", "private LAN/tether"))
            self.assertEqual(resolver.lookup("192.168.1.20"), ("local", "private LAN/tether"))
            self.assertEqual(resolver.lookup("fe80::1"), ("local", "link-local (LAN/phone)"))
            self.assertEqual(resolver.lookup("localhost"), ("local", "localhost"))
            self.assertEqual(resolver.lookup("*"), ("local", "all interfaces"))
            self.assertEqual(resolver.pending_count(), 0)
            self.assertFalse(resolver.workers_started)
            self.assertFalse(os.path.exists(resolver.cache_path))

            disabled = nc.PtrResolver(enabled=False)
            self.assertEqual(disabled.lookup("8.8.8.8"), ("disabled", "PTR unavailable"))
            self.assertEqual(disabled.pending_count(), 0)

    def test_cache_load_ttl_and_ptr_text_without_network(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"XDG_CACHE_HOME": tmp}
        ):
            cache_dir = os.path.join(tmp, "netwatch")
            os.makedirs(cache_dir)
            now = time.time()
            cache = {
                "version": 1,
                "entries": {
                    "8.8.8.8": {"ts": now, "ok": True, "name": "dns.google"},
                    "9.9.9.9": {"ts": now, "ok": False, "name": "no PTR record"},
                    "1.1.1.1": {"ts": now - nc.PTR_TTL - 10, "ok": True, "name": "one.one.one.one"},
                    "4.2.2.2": {"ts": now - nc.PTR_FAIL_TTL - 10, "ok": False, "name": "no PTR record"},
                },
            }
            with open(os.path.join(cache_dir, "ptr.json"), "w", encoding="utf-8") as fh:
                json.dump(cache, fh)
            resolver = nc.PtrResolver(enabled=True)
            self.assertEqual(resolver.lookup("8.8.8.8"), ("ok", "dns.google"))
            self.assertEqual(resolver.lookup("9.9.9.9"), ("error", "no PTR record"))
            self.assertNotIn("1.1.1.1", resolver.entries)
            self.assertNotIn("4.2.2.2", resolver.entries)
            self.assertEqual(resolver.pending_count(), 0)
            self.assertFalse(resolver.workers_started)

            class StubResolver:
                def __init__(self, result):
                    self.result = result

                def lookup(self, host):
                    return self.result

            self.assertEqual(nc.ptr_text("8.8.8.8", True, resolver), "***")
            self.assertEqual(nc.ptr_text("127.0.0.1", False, None), "loopback (this machine)")
            self.assertEqual(nc.ptr_text("8.8.8.8", False, None), "PTR?")
            self.assertEqual(
                nc.ptr_text("8.8.8.8", False, StubResolver(("ok", "dns.google"))),
                "dns.google",
            )
            self.assertEqual(
                nc.ptr_text("8.8.8.8", False, StubResolver(("pending", "PTR lookup..."))),
                "PTR lookup...",
            )
            self.assertEqual(
                nc.ptr_text("8.8.8.8", False, StubResolver(("disabled", "PTR unavailable"))),
                "PTR unavailable",
            )
            self.assertEqual(
                nc.ptr_text("8.8.8.8", False, StubResolver(("error", ""))),
                "no PTR record",
            )
            self.assertEqual(
                nc.ptr_text("8.8.8.8", False, StubResolver(("error", "PTR timed out/blocked"))),
                "PTR timed out/blocked",
            )

    def test_async_worker_caches_and_writes_private_cache(self):
        calls = []
        gate = threading.Event()
        started = threading.Event()

        def fake_query(host, timeout):
            calls.append(host)
            started.set()
            gate.wait(2.0)
            if host == "8.8.8.8":
                return True, "dns.google"
            return False, "no PTR record"

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"XDG_CACHE_HOME": tmp}
        ), mock.patch.object(nc, "query_ptr", side_effect=fake_query):
            resolver = nc.PtrResolver(enabled=True, timeout=1.0)
            self.assertEqual(resolver.lookup("8.8.8.8"), ("pending", "PTR lookup..."))
            self.assertEqual(resolver.pending_count(), 1)
            self.assertTrue(started.wait(1.0))
            gate.set()
            resolver.wait_all(2.0)
            self.assertEqual(resolver.pending_count(), 0)
            self.assertEqual(resolver.lookup("8.8.8.8"), ("ok", "dns.google"))

            gate.clear()
            started.clear()
            self.assertEqual(resolver.lookup("9.9.9.9"), ("pending", "PTR lookup..."))
            self.assertTrue(started.wait(1.0))
            gate.set()
            resolver.wait_all(2.0)
            self.assertEqual(resolver.lookup("9.9.9.9"), ("error", "no PTR record"))

            cache_dir = os.path.dirname(resolver.cache_path)
            self.assertTrue(os.path.isfile(resolver.cache_path))
            self.assertEqual(stat.S_IMODE(os.stat(cache_dir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(resolver.cache_path).st_mode), 0o600)
            with open(resolver.cache_path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["entries"]["8.8.8.8"]["name"], "dns.google")
            self.assertFalse(saved["entries"]["9.9.9.9"]["ok"])

            reloaded = nc.PtrResolver(enabled=True)
            self.assertEqual(reloaded.lookup("8.8.8.8"), ("ok", "dns.google"))
            self.assertEqual(reloaded.lookup("9.9.9.9"), ("error", "no PTR record"))
            self.assertEqual(reloaded.pending_count(), 0)
            self.assertFalse(reloaded.workers_started)
            self.assertIn("8.8.8.8", calls)
            self.assertIn("9.9.9.9", calls)

    def test_prefetch_dedupes_and_skips_local(self):
        gate = threading.Event()
        started = threading.Event()

        def slow_query(host, timeout):
            started.set()
            gate.wait(2.0)
            return True, "ptr.example"

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"XDG_CACHE_HOME": tmp}
        ), mock.patch.object(nc, "query_ptr", side_effect=slow_query):
            resolver = nc.PtrResolver(enabled=True)
            conns = [
                nc.Conn(
                    "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "40000"),
                    nc.Endpoint("8.8.8.8", "443"), "app(1)",
                ),
                nc.Conn(
                    "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "40001"),
                    nc.Endpoint("8.8.8.8", "443"), "app(1)",
                ),
                nc.Conn(
                    "tcp", "ESTAB", nc.Endpoint("127.0.0.1", "40002"),
                    nc.Endpoint("10.0.0.1", "443"), "app(1)",
                ),
            ]
            resolver.prefetch(conns)
            self.assertEqual(resolver.pending_count(), 1)
            self.assertTrue(started.wait(1.0))
            gate.set()
            resolver.wait_all(2.0)
            self.assertEqual(resolver.pending_count(), 0)
            self.assertEqual(resolver.lookup("8.8.8.8"), ("ok", "ptr.example"))

    def test_query_ptr_parses_getent_and_timeout(self):
        with mock.patch.object(nc.subprocess, "run") as run:
            run.return_value = types.SimpleNamespace(
                returncode=0, stdout="8.8.8.8 dns.google alias.example\n"
            )
            self.assertEqual(nc.query_ptr("8.8.8.8", 3.0), (True, "dns.google"))
            args, kwargs = run.call_args
            self.assertEqual(args[0][:2], ["getent", "hosts"])
            self.assertEqual(kwargs["timeout"], 3.0)

            run.side_effect = nc.subprocess.TimeoutExpired(["getent"], 3.0)
            self.assertEqual(nc.query_ptr("8.8.8.8", 3.0), (False, "PTR timed out/blocked"))

            run.side_effect = None
            run.return_value = types.SimpleNamespace(returncode=2, stdout="")
            self.assertEqual(nc.query_ptr("8.8.8.8", 3.0), (False, "no PTR record"))


class NetwatchCliTests(unittest.TestCase):
    def test_once_no_whois_exits_zero_and_prints_headings(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        netwatch = os.path.normpath(os.path.join(repo_root, "..", "netwatch.py"))
        if not os.path.isfile(netwatch):
            self.skipTest("optional companion netwatch TUI is not present")
        with tempfile.TemporaryDirectory() as tmp:
            env = os.environ.copy()
            env["XDG_CACHE_HOME"] = tmp
            res = subprocess.run(
                [sys.executable, netwatch, "--once", "--no-whois", "--width", "120"],
                cwd=tmp,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30,
            )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        for heading in (
            "NETWATCH  host=",
            "RX/DOWN",
            "OpenSnitch:",
            "INBOUND (",
            "OUTBOUND (",
            "UDP / OTHER (",
        ):
            self.assertIn(heading, res.stdout)


if __name__ == "__main__":
    unittest.main()
