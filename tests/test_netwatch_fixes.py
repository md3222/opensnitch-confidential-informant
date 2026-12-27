"""Regression tests for netwatch/netcommon privacy, cache, parsing and worker fixes."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import tempfile
import threading
import time
import types
import unittest
from types import SimpleNamespace
from unittest import mock

from gatekeeper import netcommon as nc
from gatekeeper.gui import netwatch_model as nm


def _wait_until(predicate, timeout=2.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


def _resolver_cases():
    return (
        (nc.Enricher, "query_whois", "summary", "whois.json", "WHOIS_WORKERS", "Example Org [US]"),
        (nc.PtrResolver, "query_ptr", "name", "ptr.json", "PTR_WORKERS", "dns.google"),
    )


class QueuePrivacyGateTests(unittest.TestCase):
    def test_disable_discards_queued_and_inflight_lookups(self):
        for cls, query_attr, field, cache_name, workers_attr, value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"), \
                mock.patch.object(nc, workers_attr, 1):
                gate = threading.Event()
                started = threading.Event()
                calls = []

                def slow_query(host, timeout):
                    calls.append(host)
                    started.set()
                    gate.wait(2.0)
                    return True, value

                with mock.patch.object(nc, query_attr, side_effect=slow_query):
                    resolver = cls(enabled=True, timeout=1.0)
                    self.assertEqual(resolver.lookup("8.8.8.8")[0], "pending")
                    self.assertTrue(started.wait(1.0))
                    self.assertEqual(resolver.lookup("9.9.9.9")[0], "pending")
                    self.assertEqual(resolver.lookup("1.1.1.1")[0], "pending")
                    # One in-flight query, two queued behind the single worker.
                    self.assertEqual(resolver.pending_count(), 3)
                    resolver.set_lookups_enabled(False)
                    # Queued entries are discarded immediately; only the
                    # in-flight query remains pending until it returns.
                    self.assertEqual(resolver.pending_count(), 1)
                    self.assertEqual(resolver.queue.qsize(), 0)
                    gate.set()
                    resolver.wait_all(2.0)
                    self.assertEqual(resolver.pending_count(), 0)
                    self.assertEqual(calls, ["8.8.8.8"])
                    self.assertNotIn("8.8.8.8", resolver.entries)
                    self.assertFalse(os.path.exists(resolver.cache_path))

                    # Re-enabling must not resurrect the drained queued hosts.
                    resolver.set_lookups_enabled(True)
                    time.sleep(0.1)
                    resolver.wait_all(1.0)
                    self.assertEqual(calls, ["8.8.8.8"])
                    self.assertEqual(resolver.pending_count(), 0)
                    self.assertEqual(resolver.entries, {})
                    self.assertFalse(os.path.exists(resolver.cache_path))


class DeferredSaveTests(unittest.TestCase):
    def test_single_lookup_auto_saves_without_wait_all(self):
        for cls, query_attr, field, _cache, _workers, value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"), \
                mock.patch.object(nc, query_attr, return_value=(True, value)):
                resolver = cls(enabled=True, timeout=1.0)
                resolver._save_interval = 0.05
                self.assertEqual(resolver.lookup("8.8.8.8")[0], "pending")
                self.assertTrue(
                    _wait_until(lambda: os.path.exists(resolver.cache_path), 2.0),
                    f"{cls.__name__} did not auto-save dirty cache",
                )
                with open(resolver.cache_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.assertEqual(saved["entries"]["8.8.8.8"][field], value)

    def test_flush_and_save_now_persist_dirty_cache(self):
        for cls, query_attr, field, _cache, _workers, value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"), \
                mock.patch.object(nc, query_attr, return_value=(True, value)):
                resolver = cls(enabled=True, timeout=1.0)
                resolver._save_interval = 9999.0
                resolver.lookup("8.8.8.8")
                self.assertTrue(_wait_until(lambda: resolver.pending_count() == 0, 2.0))
                self.assertFalse(os.path.exists(resolver.cache_path))
                self.assertTrue(resolver._dirty)
                self.assertTrue(resolver.flush())
                self.assertTrue(os.path.exists(resolver.cache_path))
                with open(resolver.cache_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.assertEqual(saved["entries"]["8.8.8.8"][field], value)

                resolver.lookup("9.9.9.9")
                self.assertTrue(_wait_until(lambda: resolver.pending_count() == 0, 2.0))
                self.assertTrue(resolver._dirty)
                self.assertTrue(resolver.save_now())
                with open(resolver.cache_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.assertIn("9.9.9.9", saved["entries"])

    def test_netwatch_worker_stop_flushes_dirty_caches(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"XDG_CACHE_HOME": tmp}
        ), mock.patch.object(
            nc, "trusted_helper_path", return_value="/usr/bin/whois"
        ), mock.patch.object(
            nc, "query_whois", return_value=(True, "Example [US]")
        ), mock.patch.object(
            nc, "query_ptr", return_value=(True, "dns.google")
        ):
            worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=True)
            enricher = worker.resolver.enricher
            resolver = worker.resolver.ptr
            enricher._save_interval = 9999.0
            resolver._save_interval = 9999.0
            info = worker.resolver.lookup("8.8.8.8")
            self.assertEqual(info.whois_state, "pending")
            self.assertEqual(info.ptr_state, "pending")
            self.assertTrue(
                _wait_until(lambda: worker.resolver.pending_count() == 0, 2.0)
            )
            self.assertFalse(os.path.exists(enricher.cache_path))
            self.assertFalse(os.path.exists(resolver.cache_path))
            worker.stop()
            self.assertTrue(os.path.exists(enricher.cache_path))
            self.assertTrue(os.path.exists(resolver.cache_path))
            with open(enricher.cache_path, "r", encoding="utf-8") as fh:
                self.assertIn("8.8.8.8", json.load(fh)["entries"])
            with open(resolver.cache_path, "r", encoding="utf-8") as fh:
                self.assertIn("8.8.8.8", json.load(fh)["entries"])

    def test_masked_completion_does_not_dirty_but_reenable_flushes_existing_dirty(self):
        for cls, query_attr, _field, _cache, _workers, value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"):
                # Dirty result completed while enabled but throttled/not yet saved.
                with mock.patch.object(nc, query_attr, return_value=(True, value)):
                    resolver = cls(enabled=True, timeout=1.0)
                    resolver._save_interval = 9999.0
                    resolver.lookup("8.8.8.8")
                    self.assertTrue(_wait_until(lambda: resolver.pending_count() == 0, 2.0))
                    self.assertTrue(resolver._dirty)
                    self.assertFalse(os.path.exists(resolver.cache_path))
                resolver.set_lookups_enabled(False)
                self.assertFalse(resolver.flush())
                self.assertFalse(resolver.wait_all(0.1))
                self.assertFalse(os.path.exists(resolver.cache_path))
                resolver.set_lookups_enabled(True)
                self.assertTrue(os.path.exists(resolver.cache_path))

                # A query finishing while masked is discarded and does not
                # dirty the cache; re-enabling alone writes nothing.
                os.unlink(resolver.cache_path)
                resolver.entries.clear()
                resolver._dirty = False
                resolver._last_save = time.monotonic()
                gate = threading.Event()
                started = threading.Event()

                def slow(host, timeout):
                    started.set()
                    gate.wait(2.0)
                    return True, value

                resolver.set_lookups_enabled(False)
                with mock.patch.object(nc, query_attr, side_effect=slow):
                    # Force a pending entry directly through lookup only if enabled;
                    # temporarily enable, queue, then mask before completion.
                    resolver.set_lookups_enabled(True)
                    resolver.lookup("1.1.1.1")
                    self.assertTrue(started.wait(1.0))
                    resolver.set_lookups_enabled(False)
                    gate.set()
                    resolver.wait_all(2.0)
                self.assertNotIn("1.1.1.1", resolver.entries)
                self.assertFalse(resolver._dirty)
                self.assertFalse(os.path.exists(resolver.cache_path))
                resolver.set_lookups_enabled(True)
                resolver.wait_all(0.2)
                self.assertFalse(os.path.exists(resolver.cache_path))

    def test_disable_synchronizes_with_inflight_save(self):
        for cls, _query_attr, field, _cache, _workers, _value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"):
                resolver = cls(enabled=True, timeout=1.0)
                now = time.time()
                resolver.entries = {
                    "8.8.8.8": {"ts": now, "ok": True, field: "old"}
                }
                resolver._dirty = True
                resolver._last_save = 0.0
                entered = threading.Event()
                release = threading.Event()
                writes = []
                real_write = resolver._write_cache

                def blocking_write(entries):
                    writes.append(dict(entries))
                    entered.set()
                    release.wait(2.0)
                    return real_write(entries)

                with mock.patch.object(
                    resolver, "_write_cache", side_effect=blocking_write
                ):
                    saver = threading.Thread(
                        target=resolver._save_auto, kwargs={"force": True}
                    )
                    saver.start()
                    self.assertTrue(entered.wait(1.0))
                    disabled = threading.Event()

                    def do_disable():
                        resolver.set_lookups_enabled(False)
                        disabled.set()

                    disabler = threading.Thread(target=do_disable)
                    disabler.start()
                    time.sleep(0.05)
                    # Disable must wait for the in-flight write to finish.
                    self.assertFalse(disabled.is_set())
                    release.set()
                    saver.join(2.0)
                    disabler.join(2.0)
                    self.assertTrue(disabled.is_set())
                    self.assertEqual(len(writes), 1)
                    self.assertTrue(os.path.exists(resolver.cache_path))
                    # Nothing else may write after disable returned.
                    resolver.entries["9.9.9.9"] = {
                        "ts": now,
                        "ok": True,
                        field: "late",
                    }
                    resolver._dirty = True
                    self.assertFalse(resolver._save_auto(force=True))
                    self.assertFalse(resolver.flush())
                    self.assertEqual(len(writes), 1)


class CacheWriteFailureTests(unittest.TestCase):
    def test_write_failure_keeps_dirty_and_retry_flush_succeeds(self):
        for cls, _query_attr, field, cache_name, _workers, _value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"):
                blocker = os.path.join(tmp, "blocker")
                with open(blocker, "w", encoding="utf-8") as fh:
                    fh.write("not a directory")
                cached_path = os.path.join(blocker, "netwatch", cache_name)
                resolver = cls(enabled=True, timeout=1.0)
                resolver._save_interval = 9999.0
                resolver._last_save = 0.0
                resolver.cache_path = cached_path
                resolver.entries = {
                    "8.8.8.8": {"ts": time.time(), "ok": True, field: "value"}
                }
                resolver._dirty = True

                self.assertFalse(resolver._save())
                self.assertTrue(resolver._dirty)
                self.assertEqual(resolver._last_save, 0.0)
                self.assertFalse(resolver.flush())
                self.assertTrue(resolver._dirty)
                self.assertEqual(resolver._last_save, 0.0)
                self.assertFalse(os.path.exists(cached_path))
                leaked = [
                    name
                    for _root, _dirs, files in os.walk(tmp)
                    for name in files
                    if name.endswith(".tmp")
                ]
                self.assertEqual(leaked, [])

                # A failure after the temp file was created (replace target is
                # a directory) must also clean up the temp file.
                bad_target = os.path.join(tmp, "dir-target.json")
                os.makedirs(bad_target)
                resolver.cache_path = bad_target
                resolver._dirty = True
                self.assertFalse(resolver.flush())
                self.assertTrue(resolver._dirty)
                self.assertEqual(resolver._last_save, 0.0)
                self.assertTrue(os.path.isdir(bad_target))
                leaked = [
                    name
                    for _root, _dirs, files in os.walk(tmp)
                    for name in files
                    if name.endswith(".tmp")
                ]
                self.assertEqual(leaked, [])

                # Fix the blocked parent path; flush must persist and clear dirty.
                os.unlink(blocker)
                resolver.cache_path = cached_path
                self.assertTrue(resolver.flush())
                self.assertFalse(resolver._dirty)
                self.assertGreater(resolver._last_save, 0.0)
                self.assertTrue(os.path.isfile(cached_path))
                with open(cached_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.assertEqual(saved["entries"]["8.8.8.8"][field], "value")

    def test_deferred_save_retries_after_write_failure(self):
        for cls, query_attr, field, cache_name, workers_attr, value in _resolver_cases():
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"), \
                mock.patch.object(nc, query_attr, return_value=(True, value)), \
                mock.patch.object(nc, workers_attr, 1):
                blocker = os.path.join(tmp, "netwatch")
                with open(blocker, "w", encoding="utf-8") as fh:
                    fh.write("not a directory")
                resolver = cls(enabled=True, timeout=1.0)
                resolver._save_interval = 0.05
                self.assertEqual(resolver.lookup("8.8.8.8")[0], "pending")
                self.assertTrue(
                    _wait_until(lambda: resolver.pending_count() == 0, 2.0)
                )

                def retry_scheduled():
                    with resolver.cond:
                        return resolver._retry_at is not None

                self.assertTrue(_wait_until(retry_scheduled, 2.0))
                self.assertTrue(resolver._dirty)
                self.assertFalse(os.path.exists(resolver.cache_path))
                leaked = [
                    name
                    for _root, _dirs, files in os.walk(tmp)
                    for name in files
                    if name.endswith(".tmp")
                ]
                self.assertEqual(leaked, [])

                # Fix the blocked path; the deferred retry should persist the
                # dirty cache without an explicit flush.
                os.unlink(blocker)
                self.assertTrue(
                    _wait_until(lambda: os.path.isfile(resolver.cache_path), 2.0),
                    f"{cls.__name__} deferred retry did not write cache",
                )
                self.assertTrue(_wait_until(lambda: not resolver._dirty, 2.0))
                with open(resolver.cache_path, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.assertEqual(
                    saved["entries"][f"8.8.8.8"][field],
                    value,
                )


class WorkerLifecycleTests(unittest.TestCase):
    def test_stale_run_does_not_publish_or_mutate_tracking_state(self):
        first_entered = threading.Event()
        release_first = threading.Event()
        new_published = threading.Event()
        calls_lock = threading.Lock()
        calls = []

        old_conn = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "50001"),
            nc.Endpoint("8.8.8.8", "443"), "old(1)",
            bytes_sent=10, bytes_received=20,
        )
        new_conn = nc.Conn(
            "tcp", "ESTAB", nc.Endpoint("10.0.0.2", "50002"),
            nc.Endpoint("1.1.1.1", "443"), "new(2)",
            bytes_sent=30, bytes_received=40,
        )
        # Old run's key is based on old_conn; new run's on new_conn.
        old_key = nc.conn_key(old_conn)
        new_key = nc.conn_key(new_conn)
        snapshots = []

        def blocking_load():
            with calls_lock:
                calls.append(time.monotonic())
                n = len(calls)
            if n == 1:
                first_entered.set()
                release_first.wait(2.0)
                return [old_conn]
            return [new_conn]

        def on_snapshot(snap):
            snapshots.append(snap)
            if any(
                view.local_port == 50002 for view in snap.connections
            ):
                new_published.set()

        worker = nm.NetwatchWorker(
            on_snapshot, interval=3600.0, whois_enabled=False
        )
        with mock.patch.object(
            nc, "load_conns", side_effect=blocking_load
        ), mock.patch.object(nc, "opensnitch_status", return_value="OFF"):
            worker.start()
            self.assertTrue(first_entered.wait(1.0))
            old_thread = worker._thread
            self.assertIsNotNone(old_thread)
            worker.stop(timeout=0.02)
            self.assertTrue(old_thread.is_alive())
            worker.start()
            new_thread = worker._thread
            self.assertIsNotNone(new_thread)
            self.assertIsNot(new_thread, old_thread)
            self.assertTrue(new_published.wait(1.0))
            release_first.set()
            old_thread.join(2.0)
            self.assertFalse(old_thread.is_alive())
            time.sleep(0.05)
            self.assertEqual(len(snapshots), 1)
            latest = worker.latest
            self.assertIsNotNone(latest)
            self.assertEqual(len(latest.connections), 1)
            self.assertEqual(latest.connections[0].local_port, 50002)
            self.assertIn(new_key, worker._known)
            self.assertNotIn(old_key, worker._known)
            self.assertIn(new_key, worker._byte_samples)
            self.assertNotIn(old_key, worker._byte_samples)
            worker.stop()

    def test_request_refresh_wakes_wait_promptly(self):
        snapshots = []
        second = threading.Event()

        def on_snapshot(snap):
            snapshots.append(snap)
            if len(snapshots) >= 2:
                second.set()

        worker = nm.NetwatchWorker(
            on_snapshot, interval=3600.0, whois_enabled=False
        )
        with mock.patch.object(nc, "load_conns", return_value=[]), mock.patch.object(
            nc, "opensnitch_status", return_value="OFF"
        ):
            worker.start()
            try:
                self.assertTrue(
                    _wait_until(lambda: len(snapshots) >= 1, 1.0)
                )
                started = time.monotonic()
                worker.request_refresh()
                self.assertTrue(second.wait(1.0))
                self.assertLess(time.monotonic() - started, 1.0)
            finally:
                worker.stop()


class CanonicalFieldsTests(unittest.TestCase):
    def test_ipv4_mapped_ipv6_fields_are_canonical_v4_tcp(self):
        from gatekeeper.rules import (
            SCOPE_ENDPOINT,
            build_rule,
            rule_matches_fields,
        )

        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        dest = nm.DestinationInfo(
            host="8.8.8.8",
            category="public",
            category_label="",
            whois_state="disabled",
            plain="Google",
        )
        conn = nc.Conn(
            "tcp",
            "ESTAB",
            nc.Endpoint("::ffff:10.0.0.2", "50000"),
            nc.Endpoint("::ffff:8.8.8.8", "443"),
            "firefox(123)",
            bytes_sent=1000,
            bytes_received=500,
        )
        details = {
            "pid": 123,
            "comm": "firefox",
            "exe": "/usr/lib/firefox/firefox",
            "cmdline": ["/usr/lib/firefox/firefox"],
            "command": "/usr/lib/firefox/firefox",
            "user": "matt",
            "uid": 1000,
        }
        with mock.patch.object(
            worker.resolver, "lookup", return_value=dest
        ), mock.patch.object(
            nc, "proc_details_for_label", return_value=details
        ):
            snap = worker._build_snapshot(
                {"outbound": [conn], "in_est": [], "other": [], "in_listen": []},
                now=100.0,
            )
        view = snap.connections[0]
        self.assertEqual(view.fields["src_ip"], "10.0.0.2")
        self.assertEqual(view.fields["dst_ip"], "8.8.8.8")
        self.assertEqual(view.fields["protocol"], "tcp")
        self.assertEqual(view.local_host, "10.0.0.2")
        self.assertEqual(view.remote_host, "8.8.8.8")
        connection = SimpleNamespace(
            protocol="tcp",
            dst_ip="8.8.8.8",
            dst_host="",
            dst_port=443,
            process_path="/usr/lib/firefox/firefox",
            process_args=[],
            process_id=123,
        )
        rule = build_rule(
            connection, "allow", "always", scope=SCOPE_ENDPOINT
        )
        self.assertIs(rule_matches_fields(rule, view.fields), True)

    def test_tracking_continuity_across_tcp_state_change(self):
        worker = nm.NetwatchWorker(lambda _s: None, whois_enabled=False)
        details = {
            "pid": 123,
            "comm": "firefox",
            "exe": "/usr/lib/firefox/firefox",
            "cmdline": ["/usr/lib/firefox/firefox"],
            "command": "/usr/lib/firefox/firefox",
            "user": "matt",
            "uid": 1000,
        }
        first_conn = nc.Conn(
            "tcp", "ESTAB",
            nc.Endpoint("10.0.0.2", "50000"),
            nc.Endpoint("8.8.8.8", "443"),
            "firefox(123)", bytes_sent=1000, bytes_received=500,
        )
        second_conn = nc.Conn(
            "tcp", "FIN-WAIT-1",
            nc.Endpoint("10.0.0.2", "50000"),
            nc.Endpoint("8.8.8.8", "443"),
            "firefox(123)", bytes_sent=126000, bytes_received=13500,
        )
        dest = nm.DestinationInfo(
            host="8.8.8.8", category="public", category_label="",
            whois_state="disabled", plain="Google",
        )
        with mock.patch.object(
            worker.resolver, "lookup", return_value=dest
        ), mock.patch.object(
            nc, "proc_details_for_label", return_value=details
        ):
            first = worker._build_snapshot(
                {"outbound": [first_conn], "in_est": [], "other": [], "in_listen": []},
                now=100.0,
            )
            second = worker._build_snapshot(
                {"outbound": [second_conn], "in_est": [], "other": [], "in_listen": []},
                now=101.0,
            )
        view1 = first.connections[0]
        view2 = second.connections[0]
        self.assertEqual(view1.first_seen, 100.0)
        self.assertEqual(view2.first_seen, view1.first_seen)
        self.assertNotEqual(view1.key, view2.key)
        self.assertAlmostEqual(view2.tx_bps, 1_000_000.0, places=3)
        self.assertAlmostEqual(view2.rx_bps, 104_000.0, places=3)
        self.assertIn(view2.key, worker._known)
        self.assertNotIn(view1.key, worker._known)


class ParseAndFallbackTests(unittest.TestCase):
    def test_rejected_ss_row_does_not_corrupt_previous_bytes(self):
        text = (
            "tcp ESTAB 0 0 127.0.0.1:40000 127.0.0.1:40001\n"
            "\t bytes_sent:100 bytes_received:200\n"
            "tcp BOGUS 0 0 127.0.0.1:40002 127.0.0.1:40003\n"
            "\t bytes_sent:999 bytes_received:999\n"
        )
        conns = nc.parse_ss_output(text)
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0].bytes_sent, 100)
        self.assertEqual(conns[0].bytes_received, 200)

        no_counters = (
            "tcp ESTAB 0 0 127.0.0.1:40010 127.0.0.1:40011\n"
            "not-a-socket-row\n"
            "\t bytes_sent:999 bytes_received:999\n"
        )
        conns2 = nc.parse_ss_output(no_counters)
        self.assertEqual(len(conns2), 1)
        self.assertEqual(conns2[0].bytes_sent, 0)
        self.assertEqual(conns2[0].bytes_received, 0)

    def test_proc_net_fallback_formats_comm_label_safely(self):
        header = (
            "  sl  local_address rem_address   st tx_queue rx_queue "
            "tr tm->when retrnsmt   uid  timeout inode\n"
        )
        tcp_line = (
            "   0: 0100007F:0016 00000000:0000 0A "
            "00000000:00000000 00:00000000 00000000 0 0 555\n"
        )
        comm_raw = "evil(1),\x07name\n"

        def fake_open(path, *args, **kwargs):
            if path == "/proc/net/tcp":
                return io.StringIO(header + tcp_line)
            if path == "/proc/1234/comm":
                return io.StringIO(comm_raw)
            raise OSError("missing")

        def fake_listdir(path):
            if path == "/proc":
                return ["1234"]
            if path == "/proc/1234/fd":
                return ["3"]
            return []

        def fake_readlink(path):
            if path == "/proc/1234/fd/3":
                return "socket:[555]"
            raise OSError("missing")

        with mock.patch.object(nc.os, "listdir", side_effect=fake_listdir), \
            mock.patch.object(nc.os, "readlink", side_effect=fake_readlink), \
            mock.patch("builtins.open", side_effect=fake_open):
            conns = nc._proc_net_fallback()
        self.assertEqual(len(conns), 1)
        conn = conns[0]
        expected = nc._format_proc_label([("evil(1),\x07name", 1234, None)])
        self.assertEqual(conn.proc_label, expected)
        self.assertNotIn("\x07", conn.proc_label)
        self.assertEqual(
            nc.parse_proc_label_pids(conn.proc_label),
            [("evil(1),name", 1234)],
        )

    def test_ss_inode_is_not_spoofed_by_process_comm(self):
        with mock.patch.object(nc, "_proc_entry_valid", return_value=True):
            def parse(field):
                text = (
                    "tcp ESTAB 0 0 127.0.0.1:40000 127.0.0.1:40001 "
                    f"{field}\n"
                )
                return nc.parse_ss_output(text)[0]

            self.assertEqual(
                parse('users:(("x ino:999",pid=123,fd=4)) uid:0 ino:555 sk:1 <->').inode,
                "555",
            )
            self.assertIsNone(
                parse('users:(("x ino:999",pid=123,fd=4))').inode
            )
            self.assertIsNone(
                parse('users:(("x ino:999",pid=123,fd=4)) ino:0 sk:1').inode
            )
            self.assertEqual(
                parse(
                    'users:(("x\\") ino:999 (\\"y",pid=123,fd=4)) '
                    "ino:555 sk:1 <->"
                ).inode,
                "555",
            )


class TrustedHelperSymlinkTests(unittest.TestCase):
    def test_symlink_escape_and_safe_symlink_handling(self):
        with tempfile.TemporaryDirectory() as tmp:
            trusted = os.path.join(tmp, "trusted")
            outside = os.path.join(tmp, "outside")
            os.makedirs(trusted)
            os.makedirs(outside)
            bad_target = os.path.join(outside, "whois")
            with open(bad_target, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            os.chmod(bad_target, 0o755)
            link = os.path.join(trusted, "whois")
            os.symlink(bad_target, link)
            good_target = os.path.join(trusted, "real")
            with open(good_target, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n")
            os.chmod(good_target, 0o755)
            good_link = os.path.join(trusted, "getent")
            os.symlink("real", good_link)
            root_regular = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o755, st_uid=0
            )
            with mock.patch.object(nc, "TRUSTED_HELPER_DIRS", (trusted,)), \
                mock.patch.object(nc.os, "stat", return_value=root_regular):
                self.assertEqual(nc.trusted_helper_path("whois"), "")
                self.assertEqual(nc.trusted_helper_path("getent"), good_link)
            world_writable = SimpleNamespace(
                st_mode=stat.S_IFREG | 0o777, st_uid=0
            )
            with mock.patch.object(nc, "TRUSTED_HELPER_DIRS", (trusted,)), \
                mock.patch.object(nc.os, "stat", return_value=world_writable):
                self.assertEqual(nc.trusted_helper_path("getent"), "")


class CacheLoadAndTuiTests(unittest.TestCase):
    def test_load_merges_newer_in_memory_entries_safely(self):
        for cls, field, cache_name in (
            (nc.Enricher, "summary", "whois.json"),
            (nc.PtrResolver, "name", "ptr.json"),
        ):
            with self.subTest(cls=cls.__name__), tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}), \
                mock.patch.object(nc, "trusted_helper_path", return_value="/usr/bin/whois"):
                cache_dir = os.path.join(tmp, "netwatch")
                os.makedirs(cache_dir)
                path = os.path.join(cache_dir, cache_name)
                now = time.time()

                def write(entries):
                    with open(path, "w", encoding="utf-8") as fh:
                        json.dump({"version": 1, "entries": entries}, fh)

                write({
                    "8.8.8.8": {"ts": now - 100, "ok": True, field: "disk-old"},
                    "9.9.9.9": {"ts": now - 50, "ok": True, field: "disk-kept"},
                })
                resolver = cls(enabled=True)
                self.assertTrue(resolver._cache_loaded)
                resolver.entries["8.8.8.8"] = {
                    "ts": now, "ok": True, field: "memory-new"
                }
                resolver._dirty = True
                write({
                    "8.8.8.8": {"ts": now - 200, "ok": True, field: "disk-older"},
                    "1.1.1.1": {"ts": now - 10, "ok": True, field: "disk-added"},
                })
                resolver._load()
                self.assertEqual(
                    resolver.entries["8.8.8.8"][field], "memory-new"
                )
                self.assertEqual(
                    resolver.entries["9.9.9.9"][field], "disk-kept"
                )
                self.assertEqual(
                    resolver.entries["1.1.1.1"][field], "disk-added"
                )
                self.assertTrue(resolver._dirty)

    def test_tui_unmask_skips_reload_when_loaded_and_exit_flushes(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = os.path.normpath(os.path.join(repo_root, "..", "netwatch.py"))
        if not os.path.isfile(script):
            self.skipTest("optional companion netwatch TUI is not present")
        spec = importlib.util.spec_from_file_location("netwatch_test_mod", script)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        class FakeEnricher:
            instances = []
            initial_cache_loaded = False

            def __init__(self, enabled=True, timeout=6.0):
                self.enabled = bool(enabled)
                self._helper_ok = True
                self._cache_loaded = type(self).initial_cache_loaded
                self.loads = 0
                self.enables = []
                self.flushed = 0
                FakeEnricher.instances.append(self)

            def _load(self):
                self.loads += 1
                self._cache_loaded = True

            def set_lookups_enabled(self, enabled):
                self.enables.append(bool(enabled))

            def flush(self):
                self.flushed += 1
                return True

        class FakeScreen:
            def __init__(self, keys):
                self.keys = list(keys)

            def keypad(self, value):
                pass

            def nodelay(self, value):
                pass

            def getch(self):
                if self.keys:
                    return self.keys.pop(0)
                return ord("q")

            def getmaxyx(self):
                return (30, 100)

        for cache_loaded, expected_loads in ((False, 1), (True, 0)):
            with self.subTest(cache_loaded=cache_loaded):
                FakeEnricher.instances.clear()
                FakeEnricher.initial_cache_loaded = cache_loaded
                mod.Enricher = FakeEnricher
                args = SimpleNamespace(
                    no_whois=False,
                    mask=True,
                    whois_timeout=1.0,
                    ifaces=None,
                    interval=3600.0,
                )
                screen = FakeScreen([ord("m"), ord("q")])
                with mock.patch.object(mod.curses, "curs_set", return_value=None), \
                    mock.patch.object(mod.curses, "wrapper", side_effect=lambda fn: fn(screen)), \
                    mock.patch.object(mod, "init_colors", return_value={}), \
                    mock.patch.object(mod, "collect_view", return_value={"mask": True}), \
                    mock.patch.object(mod, "find_selection", return_value=(None, 0)), \
                    mock.patch.object(mod, "draw_curses", return_value=None):
                    self.assertEqual(mod.run_tui(args), 0)
                instance = FakeEnricher.instances[0]
                self.assertEqual(instance.flushed, 1)
                self.assertEqual(instance.loads, expected_loads)
                self.assertEqual(instance.enables, [True])


if __name__ == "__main__":
    unittest.main()
