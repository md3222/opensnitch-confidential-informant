"""Focused tests for agent approval signalling and CLI helpers.

Run with:
    QT_QPA_PLATFORM=offscreen python3 -m unittest tests.test_agent_signal -v
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PyQt5 import QtWidgets  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402

from gatekeeper import agent_signal  # noqa: E402

from gatekeeper.daemon_server import (  # noqa: E402
    MissedInfo,
    OperationResult,
    PendingInfo,
)
from gatekeeper.gui import application  # noqa: E402
from gatekeeper.gui.controller import CoreBridge, GatekeeperController  # noqa: E402
from gatekeeper.proto_bridge import clone  # noqa: E402
from gatekeeper.rules import build_rule  # noqa: E402
from tools.mock_daemon import make_connection  # noqa: E402

_TMP_ROOT = "/tmp/opencode" if os.path.isdir("/tmp/opencode") else None


def _make_tempdir():
    return tempfile.TemporaryDirectory(dir=_TMP_ROOT)


def _connection(
    path: str = "/usr/bin/curl",
    host: str = "example.com",
    ip: str = "203.0.113.9",
    port: int = 443,
    protocol: str = "tcp",
):
    base = clone(make_connection(path or "/usr/bin/curl", host or ip or ""))
    base.process_path = path
    base.dst_host = host
    base.dst_ip = ip
    base.dst_port = port
    base.protocol = protocol
    return base


def _rule(action: str = "allow", duration: str = "once", conn=None):
    return build_rule(
        conn if conn is not None else _connection(),
        action,
        duration,
        scope="app",
    )


def _pending_info(
    token: int = 1,
    conn=None,
    created: float | None = None,
    peer: str = "unix:///tmp/fake.sock",
):
    conn = conn if conn is not None else _connection()
    if created is None:
        created = time.time()
    return PendingInfo(
        token=token,
        peer=peer,
        connection=conn,
        created=float(created),
        group_key=(
            peer,
            str(getattr(conn, "process_path", "") or ""),
            float(created),
        ),
    )


def _write_status_payload(path, **kwargs):
    kwargs.setdefault("pid", os.getpid())
    payload = agent_signal.build_status(**kwargs)
    agent_signal.write_status(payload, path)
    return payload


class FakeService:
    def __init__(self):
        self.pending: list[PendingInfo] = []
        self.missed: list[MissedInfo] = []
        self.rules: list = []
        self.status = {
            "connected": True,
            "protected": True,
            "subscribed": True,
            "peer": "unix:///tmp/fake.sock",
            "rules": [],
        }

    def pending_snapshot(self):
        return list(self.pending)

    def get_missed(self):
        return list(self.missed)

    def get_rules(self, peer=None):
        return list(self.rules)

    def primary_status(self):
        return dict(self.status)

    def resolve_pending(
        self,
        tokens,
        action,
        duration,
        scope="app",
        ignore_stale=False,
    ):
        wanted = {int(token) for token in tokens}
        matched = [info for info in self.pending if info.token in wanted]
        if not matched:
            if ignore_stale:
                result = OperationResult(True, rule=None)
                result.resolved_tokens = 0
                result.resolved_token_ids = []
                return result
            return OperationResult(False, "That request is no longer waiting")
        self.pending = [
            info for info in self.pending if info.token not in wanted
        ]
        rule = _rule(action, duration, matched[0].connection)
        result = OperationResult(True, rule=rule)
        result.resolved_tokens = len(matched)
        result.resolved_token_ids = sorted(info.token for info in matched)
        result.rules = [rule]
        return result


class PathResolutionTests(unittest.TestCase):
    def test_prefers_existing_absolute_xdg_runtime_dir(self):
        with _make_tempdir() as temp:
            runtime = os.path.join(temp, "run")
            cache = os.path.join(temp, "cache")
            os.makedirs(runtime)
            os.makedirs(cache)
            with mock.patch.dict(
                os.environ,
                {"XDG_RUNTIME_DIR": runtime, "XDG_CACHE_HOME": cache},
            ):
                self.assertEqual(
                    agent_signal.status_path(),
                    os.path.join(
                        runtime, "gatekeeper", "agent-status.json"
                    ),
                )

    def test_falls_back_to_cache_when_runtime_missing_relative_or_file(self):
        with _make_tempdir() as temp:
            cache = os.path.join(temp, "cache")
            not_dir = os.path.join(temp, "not-a-dir")
            with open(not_dir, "w", encoding="utf-8") as fh:
                fh.write("x")
            for runtime in (
                "",
                "relative/run",
                os.path.join(temp, "missing"),
                not_dir,
            ):
                with self.subTest(runtime=runtime):
                    with mock.patch.dict(
                        os.environ,
                        {
                            "XDG_RUNTIME_DIR": runtime,
                            "XDG_CACHE_HOME": cache,
                        },
                    ):
                        self.assertEqual(
                            agent_signal.status_path(),
                            os.path.join(
                                cache, "gatekeeper", "agent-status.json"
                            ),
                        )

    def test_cache_fallback_uses_home_when_unset_or_relative(self):
        with _make_tempdir() as temp:
            for cache_value in ("", "relative-cache"):
                with self.subTest(cache=cache_value):
                    with mock.patch.dict(
                        os.environ,
                        {
                            "XDG_RUNTIME_DIR": temp,
                            "XDG_CACHE_HOME": cache_value,
                            "HOME": temp,
                        },
                    ):
                        # XDG_RUNTIME_DIR points at a real existing dir, so
                        # remove it to reach the cache fallback.
                        os.environ.pop("XDG_RUNTIME_DIR", None)
                        self.assertEqual(
                            agent_signal.status_path(),
                            os.path.join(
                                temp,
                                ".cache",
                                "gatekeeper",
                                "agent-status.json",
                            ),
                        )

    def test_unsafe_xdg_runtime_dir_falls_back_to_cache(self):
        with _make_tempdir() as temp:
            cache = os.path.join(temp, "cache")
            real_runtime = os.path.join(temp, "real-run")
            os.makedirs(real_runtime)
            link_runtime = os.path.join(temp, "link-run")
            os.symlink(real_runtime, link_runtime)
            for runtime in ("/proc", "/sys", "/tmp", link_runtime):
                with self.subTest(runtime=runtime):
                    with mock.patch.dict(
                        os.environ,
                        {
                            "XDG_RUNTIME_DIR": runtime,
                            "XDG_CACHE_HOME": cache,
                        },
                    ):
                        self.assertEqual(
                            agent_signal.status_path(),
                            os.path.join(
                                cache, "gatekeeper", "agent-status.json"
                            ),
                        )

    def test_home_empty_or_relative_uses_passwd_home(self):
        with _make_tempdir() as temp:
            fake_home = os.path.join(temp, "passwd-home")
            os.makedirs(fake_home)
            entry = mock.Mock(pw_dir=fake_home)
            for home in ("", "relative-home"):
                with self.subTest(home=home):
                    with mock.patch.dict(
                        os.environ,
                        {
                            "XDG_RUNTIME_DIR": "",
                            "XDG_CACHE_HOME": "",
                            "HOME": home,
                        },
                    ), mock.patch.object(
                        agent_signal.pwd,
                        "getpwuid",
                        return_value=entry,
                    ) as getpwuid:
                        self.assertEqual(
                            agent_signal.status_path(),
                            os.path.join(
                                fake_home,
                                ".cache",
                                "gatekeeper",
                                "agent-status.json",
                            ),
                        )
                        getpwuid.assert_called_with(os.getuid())


class FileSafetyTests(unittest.TestCase):
    def test_atomic_write_permissions_and_readback(self):
        with _make_tempdir() as temp:
            status_dir = os.path.join(temp, "gatekeeper")
            path = os.path.join(status_dir, "agent-status.json")
            payload = agent_signal.build_status(
                pending=[_pending_info(token=1, created=1000.0)],
                mask=False,
                connected=True,
                protected=True,
                now=1005.0,
            )
            agent_signal.write_status(payload, path)
            file_stat = os.stat(path)
            self.assertEqual(stat.S_IMODE(file_stat.st_mode), 0o600)
            dir_stat = os.stat(status_dir)
            self.assertEqual(stat.S_IMODE(dir_stat.st_mode), 0o700)
            self.assertEqual(
                sorted(os.listdir(status_dir)), ["agent-status.json"]
            )
            read = agent_signal.read_status(path)
            self.assertIsNotNone(read)
            self.assertEqual(read["pending_count"], 1)
            self.assertEqual(read["gatekeeper"]["pid"], os.getpid())

    def test_clear_status_removes_file_and_is_safe(self):
        with _make_tempdir() as temp:
            path = os.path.join(temp, "gatekeeper", "agent-status.json")
            _write_status_payload(path)
            self.assertIsNotNone(agent_signal.read_status(path))
            self.assertTrue(agent_signal.clear_status(path))
            self.assertFalse(os.path.exists(path))
            self.assertFalse(agent_signal.clear_status(path))
            self.assertFalse(
                agent_signal.clear_status(os.path.join(temp, "missing.json"))
            )

    def test_symlinks_are_not_followed(self):
        with _make_tempdir() as temp:
            outside = os.path.join(temp, "outside.json")
            with open(outside, "w", encoding="utf-8") as fh:
                fh.write("keep me")
            link = os.path.join(temp, "agent-status.json")
            os.symlink(outside, link)
            payload = agent_signal.build_status()
            with self.assertRaises(OSError):
                agent_signal.write_status(payload, link)
            with open(outside, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "keep me")
            self.assertIsNone(agent_signal.read_status(link))

            # clear_status unlinks the symlink itself, never the target.
            self.assertTrue(agent_signal.clear_status(link))
            self.assertFalse(os.path.lexists(link))
            with open(outside, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "keep me")

            real_dir = os.path.join(temp, "real-dir")
            os.makedirs(real_dir)
            link_dir = os.path.join(temp, "link-dir")
            os.symlink(real_dir, link_dir)
            with self.assertRaises(OSError):
                agent_signal.write_status(
                    payload, os.path.join(link_dir, "agent-status.json")
                )

    def test_parent_symlink_rejected_for_read_and_clear(self):
        with _make_tempdir() as temp:
            real_dir = os.path.join(temp, "real")
            os.makedirs(real_dir)
            real_path = os.path.join(real_dir, "gatekeeper", "agent-status.json")
            _write_status_payload(real_path)
            link_parent = os.path.join(temp, "linked")
            os.symlink(real_dir, link_parent)
            linked_path = os.path.join(
                link_parent, "gatekeeper", "agent-status.json"
            )
            self.assertIsNotNone(agent_signal.read_status(real_path))
            self.assertIsNone(agent_signal.read_status(linked_path))
            self.assertFalse(agent_signal.clear_status(linked_path))
            self.assertTrue(os.path.exists(real_path))

            # An unsafe writable parent directory is rejected too.
            status_dir = os.path.dirname(real_path)
            os.chmod(status_dir, 0o777)
            self.assertIsNone(agent_signal.read_status(real_path))
            self.assertFalse(agent_signal.clear_status(real_path))
            self.assertTrue(os.path.exists(real_path))
            os.chmod(status_dir, 0o700)

    def test_invalid_missing_huge_dead_pid_and_not_running_return_none(self):
        with _make_tempdir() as temp:
            path = os.path.join(temp, "gatekeeper", "agent-status.json")
            self.assertIsNone(agent_signal.read_status(path))

            os.makedirs(os.path.dirname(path), mode=0o700)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            self.assertIsNone(agent_signal.read_status(path))

            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{" + " " * (agent_signal.MAX_STATUS_BYTES + 10) + "}")
            self.assertIsNone(agent_signal.read_status(path))

            dead = agent_signal.build_status(pid=999999999)
            agent_signal.write_status(dead, path)
            self.assertIsNone(agent_signal.read_status(path))

            stopped = agent_signal.build_status(pid=os.getpid())
            stopped["gatekeeper"]["running"] = False
            agent_signal.write_status(stopped, path)
            self.assertIsNone(agent_signal.read_status(path))

            bad_version = agent_signal.build_status(pid=os.getpid())
            bad_version["version"] = 2
            agent_signal.write_status(bad_version, path)
            self.assertIsNone(agent_signal.read_status(path))

            live = agent_signal.build_status(
                pending=[_pending_info()], pid=os.getpid()
            )
            agent_signal.write_status(live, path)
            self.assertIsNotNone(agent_signal.read_status(path))

            with mock.patch("os.kill", side_effect=PermissionError):
                self.assertIsNotNone(agent_signal.read_status(path))
            with mock.patch("os.kill", side_effect=ProcessLookupError):
                self.assertIsNone(agent_signal.read_status(path))


class BuildStatusTests(unittest.TestCase):
    def test_unmasked_pending_and_decisions_schema(self):
        conn = _connection(
            path="/home/alice/secret-script.py",
            host="secret.example.com",
            ip="203.0.113.7",
            port=443,
            protocol="TCP",
        )
        info = _pending_info(token=7, conn=conn, created=1000.0)
        decisions = [
            {
                "token": 3,
                "at": 990.0,
                "action": "allow",
                "duration": "once",
                "app": "/usr/bin/curl",
                "host": "private.example.net",
                "ip": "198.51.100.4",
                "port": 8443,
                "protocol": "tcp",
            }
        ]
        status = agent_signal.build_status(
            [info],
            decisions,
            mask=False,
            connected=True,
            protected=True,
            pid=123,
            now=1012.5,
        )
        self.assertEqual(status["version"], 1)
        self.assertEqual(
            status["gatekeeper"],
            {
                "running": True,
                "pid": 123,
                "connected": True,
                "protected": True,
                "privacy_mask": False,
            },
        )
        self.assertEqual(status["updated_at"], 1012.5)
        self.assertTrue(status["waiting_for_approval"])
        self.assertEqual(status["pending_count"], 1)
        entry = status["pending"][0]
        self.assertEqual(
            set(entry),
            {
                "token",
                "app",
                "destination",
                "host",
                "ip",
                "port",
                "protocol",
                "summary",
                "since",
                "waiting_seconds",
            },
        )
        self.assertEqual(entry["token"], 7)
        self.assertEqual(entry["app"], "secret-script.py")
        self.assertEqual(entry["destination"], "secret.example.com")
        self.assertEqual(entry["host"], "secret.example.com")
        self.assertEqual(entry["ip"], "203.0.113.7")
        self.assertEqual(entry["port"], 443)
        self.assertEqual(entry["protocol"], "tcp")
        self.assertEqual(
            entry["summary"],
            "secret-script.py is waiting for user approval to reach "
            "secret.example.com.",
        )
        self.assertEqual(entry["since"], 1000.0)
        self.assertAlmostEqual(entry["waiting_seconds"], 12.5)

        decision = status["recent_decisions"][0]
        self.assertEqual(
            set(decision),
            {
                "token",
                "at",
                "action",
                "duration",
                "app",
                "destination",
                "summary",
            },
        )
        self.assertEqual(decision["token"], 3)
        self.assertEqual(decision["action"], "allow")
        self.assertEqual(decision["duration"], "once")
        self.assertEqual(decision["app"], "curl")
        self.assertEqual(decision["destination"], "private.example.net")
        self.assertIn("allow", decision["summary"])
        self.assertEqual(status["last_decision"], decision)

    def test_destination_falls_back_to_ip_and_unknown_app(self):
        conn = _connection(path="", host="", ip="203.0.113.7", port=53)
        info = _pending_info(token=2, conn=conn, created=100.0)
        status = agent_signal.build_status([info], now=105.0)
        entry = status["pending"][0]
        self.assertEqual(entry["app"], "Unknown app")
        self.assertEqual(entry["destination"], "203.0.113.7")
        self.assertEqual(entry["host"], "")
        self.assertEqual(entry["ip"], "203.0.113.7")
        self.assertEqual(entry["port"], 53)

    def test_masked_status_never_leaks_raw_connection_details(self):
        conn = _connection(
            path="/home/alice/secret-script.py",
            host="secret.example.com",
            ip="203.0.113.7",
            port=443,
            protocol="tcp",
        )
        info = _pending_info(token=7, conn=conn, created=1000.0)
        decisions = [
            {
                "token": 3,
                "at": 990.0,
                "action": "deny",
                "duration": "always",
                "app": "/usr/bin/curl",
                "host": "private.example.net",
                "ip": "198.51.100.4",
                "port": 8443,
                "protocol": "tcp",
                "summary": "raw curl -> private.example.net",
            }
        ]
        status = agent_signal.build_status(
            [info],
            decisions,
            mask=True,
            connected=True,
            protected=True,
            pid=123,
            now=1012.5,
        )
        self.assertTrue(status["gatekeeper"]["privacy_mask"])
        entry = status["pending"][0]
        self.assertEqual(entry["app"], "Hidden app")
        self.assertEqual(entry["destination"], "Hidden destination")
        self.assertEqual(entry["host"], "")
        self.assertEqual(entry["ip"], "")
        self.assertEqual(entry["port"], 0)
        self.assertEqual(entry["protocol"], "")
        self.assertEqual(
            entry["summary"],
            "Hidden app is waiting for user approval to reach "
            "Hidden destination.",
        )
        decision = status["recent_decisions"][0]
        self.assertEqual(decision["app"], "Hidden app")
        self.assertEqual(decision["destination"], "Hidden destination")
        self.assertNotIn("curl", decision["summary"])
        self.assertNotIn("private.example.net", decision["summary"])
        self.assertEqual(status["last_decision"], decision)

        serialized = json.dumps(status)
        for leaked in (
            "/home/alice",
            "secret-script.py",
            "secret.example.com",
            "203.0.113.7",
            "/usr/bin/curl",
            "curl",
            "private.example.net",
            "198.51.100.4",
        ):
            self.assertNotIn(leaked, serialized)

    def test_recent_decisions_are_limited(self):
        decisions = [
            {
                "token": token,
                "at": float(token),
                "action": "allow",
                "duration": "once",
                "app": "curl",
                "destination": "example.com",
            }
            for token in range(1, 21)
        ]
        status = agent_signal.build_status(
            recent_decisions=decisions, now=100.0
        )
        self.assertEqual(
            len(status["recent_decisions"]),
            agent_signal.MAX_RECENT_DECISIONS,
        )
        self.assertEqual(
            status["recent_decisions"][0]["token"],
            20 - agent_signal.MAX_RECENT_DECISIONS + 1,
        )
        self.assertEqual(status["recent_decisions"][-1]["token"], 20)
        self.assertEqual(status["last_decision"]["token"], 20)

    def test_empty_pending_has_no_waiting_state(self):
        status = agent_signal.build_status(recent_decisions=[])
        self.assertFalse(status["waiting_for_approval"])
        self.assertEqual(status["pending_count"], 0)
        self.assertEqual(status["pending"], [])
        self.assertIsNone(status["last_decision"])

    def test_unknown_decision_action_is_normalized_to_missed(self):
        injected = "/home/alice/secret-action"
        decisions = [
            {
                "token": 1,
                "at": 100.0,
                "action": injected,
                "duration": "once",
                "app": "/usr/bin/curl",
                "host": "private.example.net",
                "summary": f"evil summary {injected}",
            }
        ]
        masked = agent_signal.build_status(
            recent_decisions=decisions, mask=True, now=101.0
        )
        decision = masked["recent_decisions"][0]
        self.assertEqual(decision["action"], "missed")
        self.assertEqual(
            decision["summary"],
            "Hidden app -> Hidden destination: missed",
        )
        serialized = json.dumps(masked)
        self.assertNotIn(injected, serialized)
        self.assertNotIn("secret-action", serialized)

        unmasked = agent_signal.build_status(
            recent_decisions=decisions, mask=False, now=101.0
        )
        self.assertEqual(unmasked["recent_decisions"][0]["action"], "missed")


class ControllerAgentSignalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication(
            []
        )

    def setUp(self):
        self.tempdir = _make_tempdir()
        self.addCleanup(self.tempdir.cleanup)
        self.temp = self.tempdir.name
        self.status_path = os.path.join(
            self.temp, "gatekeeper", "agent-status.json"
        )
        self.settings = QSettings(
            os.path.join(self.temp, "gatekeeper.ini"), QSettings.IniFormat
        )
        self.service = FakeService()

    def _controller(self, *, enabled: bool = True, path=..., start: bool = True):
        if path is ...:
            path = self.status_path
        controller = GatekeeperController(
            self.service,
            CoreBridge(),
            "unix:///tmp/fake.sock",
            settings=self.settings,
            whois_enabled=False,
            sample_interval=5.0,
            agent_signal_enabled=enabled,
            agent_status_path=path,
        )
        self.addCleanup(controller.shutdown)
        if start:
            controller.start()
        return controller

    def test_init_pending_mask_and_confirmation_flow(self):
        info = _pending_info(
            token=1,
            conn=_connection(
                path="/usr/bin/curl",
                host="example.com",
                ip="203.0.113.9",
                port=443,
            ),
            created=time.time(),
        )
        self.service.pending = [info]
        controller = self._controller()

        status = agent_signal.read_status(self.status_path)
        self.assertIsNotNone(status)
        self.assertTrue(status["waiting_for_approval"])
        self.assertEqual(status["pending_count"], 1)
        entry = status["pending"][0]
        self.assertEqual(entry["token"], 1)
        self.assertEqual(entry["app"], "curl")
        self.assertEqual(entry["destination"], "example.com")
        self.assertEqual(entry["ip"], "203.0.113.9")
        self.assertEqual(entry["port"], 443)
        self.assertIn("curl is waiting for user approval", entry["summary"])
        self.assertTrue(status["gatekeeper"]["running"])
        self.assertEqual(status["gatekeeper"]["pid"], os.getpid())
        self.assertTrue(status["gatekeeper"]["connected"])
        self.assertTrue(status["gatekeeper"]["protected"])

        controller.set_mask(True)
        masked = agent_signal.read_status(self.status_path)
        self.assertTrue(masked["gatekeeper"]["privacy_mask"])
        self.assertEqual(masked["pending"][0]["app"], "Hidden app")
        self.assertEqual(
            masked["pending"][0]["destination"], "Hidden destination"
        )
        self.assertEqual(masked["pending"][0]["host"], "")
        self.assertEqual(masked["pending"][0]["ip"], "")
        raw_text = json.dumps(masked)
        for leaked in (
            "/usr/bin/curl",
            "curl",
            "example.com",
            "203.0.113.9",
        ):
            self.assertNotIn(leaked, raw_text)
        controller.set_mask(False)

        # Resolution: pending_removed("decided") keeps metadata until the
        # matching pending_confirmed arrives.
        self.service.pending = []
        controller.on_core_event(
            "pending_removed",
            {
                "token": 1,
                "reason": "decided",
                "entry": info,
                "missed": False,
            },
        )
        after_remove = agent_signal.read_status(self.status_path)
        # Awaiting confirmation keeps the resolved token visible as pending so
        # --agent-wait cannot resolve before the decision is recorded.
        self.assertTrue(after_remove["waiting_for_approval"])
        self.assertEqual(after_remove["pending_count"], 1)
        self.assertEqual(after_remove["pending"][0]["token"], 1)
        self.assertEqual(after_remove["recent_decisions"], [])

        rule = _rule("allow", "once")
        controller.on_core_event(
            "pending_confirmed", {"token": 1, "rule": rule}
        )
        resolved = agent_signal.read_status(self.status_path)
        self.assertFalse(resolved["waiting_for_approval"])
        self.assertEqual(resolved["pending_count"], 0)
        self.assertEqual(len(resolved["recent_decisions"]), 1)
        decision = resolved["recent_decisions"][0]
        self.assertEqual(decision["token"], 1)
        self.assertEqual(decision["action"], "allow")
        self.assertEqual(decision["duration"], "once")
        self.assertEqual(decision["app"], "curl")
        self.assertEqual(decision["destination"], "example.com")
        self.assertEqual(resolved["last_decision"], decision)
        self.assertGreater(decision["at"], 0)

        # Cancelled/missed events record cancelled and do not duplicate on
        # missed_changed.
        info2 = _pending_info(token=2, created=time.time())
        self.service.pending = [info2]
        controller.on_core_event("pending_added", info2)
        added = agent_signal.read_status(self.status_path)
        self.assertTrue(added["waiting_for_approval"])
        self.assertEqual(added["pending"][0]["token"], 2)

        self.service.pending = []
        missed = MissedInfo(
            token=2,
            peer=info2.peer,
            connection=info2.connection,
            missed_at=time.time(),
            reason="cancelled",
            group_key=info2.group_key,
        )
        self.service.missed = [missed]
        controller.on_core_event(
            "pending_removed",
            {
                "token": 2,
                "reason": "cancelled",
                "entry": info2,
                "missed": True,
            },
        )
        cancelled = agent_signal.read_status(self.status_path)
        self.assertFalse(cancelled["waiting_for_approval"])
        self.assertEqual(
            cancelled["recent_decisions"][-1]["action"], "cancelled"
        )
        controller.on_core_event("missed_changed", [info2.connection])
        after_missed = agent_signal.read_status(self.status_path)
        self.assertEqual(len(after_missed["recent_decisions"]), 2)
        self.assertEqual(
            after_missed["recent_decisions"][-1]["action"], "cancelled"
        )

        # Reject confirmation records reject + duration.
        info3 = _pending_info(token=3, created=time.time())
        self.service.pending = [info3]
        controller._refresh_pending()
        self.service.pending = []
        controller.on_core_event(
            "pending_removed",
            {
                "token": 3,
                "reason": "decided",
                "entry": info3,
                "missed": False,
            },
        )
        controller.on_core_event(
            "pending_confirmed",
            {"token": 3, "rule": _rule("reject", "always")},
        )
        rejected = agent_signal.read_status(self.status_path)
        self.assertEqual(
            rejected["last_decision"]["action"], "reject"
        )
        self.assertEqual(
            rejected["last_decision"]["duration"], "always"
        )

        controller.shutdown()
        self.assertFalse(os.path.exists(self.status_path))

    def test_mask_toggle_rewrites_existing_decisions(self):
        info = _pending_info(
            token=1,
            conn=_connection(
                path="/opt/secret-tool",
                host="secret.internal",
                ip="10.1.2.3",
                port=8443,
            ),
            created=time.time(),
        )
        self.service.pending = [info]
        controller = self._controller()
        controller.on_core_event(
            "pending_confirmed",
            {"token": 1, "rule": _rule("allow", "once")},
        )
        unmasked = agent_signal.read_status(self.status_path)
        self.assertEqual(unmasked["last_decision"]["app"], "secret-tool")
        self.assertEqual(
            unmasked["last_decision"]["destination"], "secret.internal"
        )
        controller.set_mask(True)
        masked = agent_signal.read_status(self.status_path)
        self.assertEqual(masked["last_decision"]["app"], "Hidden app")
        self.assertEqual(
            masked["last_decision"]["destination"], "Hidden destination"
        )
        self.assertNotIn("secret-tool", json.dumps(masked))
        self.assertNotIn("secret.internal", json.dumps(masked))
        self.assertNotIn("10.1.2.3", json.dumps(masked))

    def test_default_disabled_controller_does_zero_file_operations(self):
        self.service.pending = [
            _pending_info(token=1, created=time.time())
        ]
        with mock.patch.object(
            agent_signal,
            "write_status",
            side_effect=AssertionError("write_status called when disabled"),
        ), mock.patch.object(
            agent_signal,
            "clear_status",
            side_effect=AssertionError("clear_status called when disabled"),
        ), mock.patch.object(
            agent_signal,
            "status_path",
            side_effect=AssertionError("status_path called when disabled"),
        ):
            controller = GatekeeperController(
                self.service,
                CoreBridge(),
                "unix:///tmp/fake.sock",
                settings=self.settings,
                whois_enabled=False,
                sample_interval=5.0,
                agent_status_path=self.status_path,
            )
            self.addCleanup(controller.shutdown)
            self.assertFalse(os.path.exists(self.status_path))
            info = self.service.pending[0]
            controller.on_core_event("pending_added", info)
            controller.on_core_event(
                "pending_removed",
                {
                    "token": 1,
                    "reason": "cancelled",
                    "entry": info,
                    "missed": True,
                },
            )
            controller.on_core_event(
                "pending_confirmed",
                {"token": 1, "rule": _rule("allow", "once")},
            )
            controller.set_mask(True)
            controller._refresh_pending(force=True)
            controller._refresh_status()
            controller.shutdown()
            self.assertFalse(os.path.exists(self.status_path))

    def test_auto_allowed_confirmation_still_updates_agent_status(self):
        info = _pending_info(token=9, created=time.time())
        self.service.pending = [info]
        controller = self._controller()
        emitted = []
        controller.pending_confirmed.connect(emitted.append)
        controller._auto_tokens.add(9)
        controller.on_core_event(
            "pending_confirmed",
            {"token": 9, "rule": _rule("allow", "once")},
        )
        self.assertEqual(emitted, [])
        status = agent_signal.read_status(self.status_path)
        self.assertFalse(status["waiting_for_approval"])
        self.assertEqual(status["last_decision"]["action"], "allow")
        self.assertEqual(status["last_decision"]["duration"], "once")
        self.assertEqual(status["last_decision"]["token"], 9)

    def test_stale_and_missed_refresh_records_actions(self):
        info = _pending_info(token=4, created=time.time())
        self.service.pending = [info]
        controller = self._controller()
        self.service.pending = []
        controller._refresh_pending(force=True)
        status = agent_signal.read_status(self.status_path)
        self.assertFalse(status["waiting_for_approval"])
        self.assertEqual(status["last_decision"]["action"], "missed")

        info5 = _pending_info(token=5, created=time.time())
        self.service.pending = [info5]
        controller.on_core_event("pending_added", info5)
        self.service.pending = []
        self.service.missed = [
            MissedInfo(
                token=5,
                peer=info5.peer,
                connection=info5.connection,
                missed_at=time.time(),
                reason="cancelled",
                group_key=info5.group_key,
            )
        ]
        controller._refresh_pending(force=True)
        status2 = agent_signal.read_status(self.status_path)
        self.assertEqual(status2["last_decision"]["token"], 5)
        self.assertEqual(status2["last_decision"]["action"], "cancelled")

    def test_resolve_pending_waits_for_confirmation_and_status_changes_write(self):
        info = _pending_info(token=6, created=time.time())
        self.service.pending = [info]
        controller = self._controller()
        res = controller.resolve_pending([6], "allow", "once")
        self.assertTrue(res.ok)
        status = agent_signal.read_status(self.status_path)
        self.assertTrue(status["waiting_for_approval"])
        self.assertEqual(status["pending_count"], 1)
        self.assertEqual(status["pending"][0]["token"], 6)
        self.assertEqual(status["recent_decisions"], [])
        controller.on_core_event(
            "pending_confirmed",
            {"token": 6, "rule": _rule("allow", "once")},
        )
        status = agent_signal.read_status(self.status_path)
        self.assertFalse(status["waiting_for_approval"])
        self.assertEqual(status["last_decision"]["action"], "allow")

        self.service.status["connected"] = False
        self.service.status["protected"] = False
        controller._refresh_status()
        disconnected = agent_signal.read_status(self.status_path)
        self.assertFalse(disconnected["gatekeeper"]["connected"])
        self.assertFalse(disconnected["gatekeeper"]["protected"])

    def test_second_launch_does_not_create_or_clear_running_status(self):
        self.service.pending = [
            _pending_info(token=1, created=time.time())
        ]
        first = self._controller()
        initial = agent_signal.read_status(self.status_path)
        self.assertIsNotNone(initial)
        first_instance = initial["gatekeeper"]["instance"]
        self.assertTrue(first_instance)

        settings2 = QSettings(
            os.path.join(self.temp, "gatekeeper2.ini"), QSettings.IniFormat
        )
        second = GatekeeperController(
            self.service,
            CoreBridge(),
            "unix:///tmp/fake.sock",
            settings=settings2,
            whois_enabled=False,
            sample_interval=5.0,
            agent_signal_enabled=True,
            agent_status_path=self.status_path,
        )
        self.addCleanup(second.shutdown)
        # Construction alone must not write or modify the running instance.
        unchanged = agent_signal.read_status(self.status_path)
        self.assertIsNotNone(unchanged)
        self.assertEqual(
            unchanged["gatekeeper"]["instance"], first_instance
        )
        self.assertEqual(unchanged["pending"][0]["token"], 1)
        second.shutdown()
        after_failed_launch = agent_signal.read_status(self.status_path)
        self.assertIsNotNone(after_failed_launch)
        self.assertEqual(
            after_failed_launch["gatekeeper"]["instance"], first_instance
        )
        self.assertEqual(after_failed_launch["pending"][0]["token"], 1)

        # A second started instance takes ownership; the first instance's
        # shutdown must not remove the newer status file.
        third_settings = QSettings(
            os.path.join(self.temp, "gatekeeper3.ini"), QSettings.IniFormat
        )
        third = GatekeeperController(
            self.service,
            CoreBridge(),
            "unix:///tmp/fake.sock",
            settings=third_settings,
            whois_enabled=False,
            sample_interval=5.0,
            agent_signal_enabled=True,
            agent_status_path=self.status_path,
        )
        self.addCleanup(third.shutdown)
        third.start()
        second_instance = agent_signal.read_status(self.status_path)[
            "gatekeeper"
        ]["instance"]
        self.assertNotEqual(second_instance, first_instance)
        first.shutdown()
        surviving = agent_signal.read_status(self.status_path)
        self.assertIsNotNone(surviving)
        self.assertEqual(
            surviving["gatekeeper"]["instance"], second_instance
        )
        third.shutdown()
        self.assertIsNone(agent_signal.read_status(self.status_path))

    def test_partial_legacy_resolution_keeps_unresolved_token_pending(self):
        for include_count in (True, False):
            with self.subTest(include_count=include_count):
                service = FakeService()
                info1 = _pending_info(token=1, created=time.time())
                info2 = _pending_info(token=2, created=time.time())
                service.pending = [info1, info2]
                path = os.path.join(
                    self.temp,
                    f"partial-{include_count}",
                    "gatekeeper",
                    "agent-status.json",
                )
                controller = GatekeeperController(
                    service,
                    CoreBridge(),
                    "unix:///tmp/fake.sock",
                    settings=self.settings,
                    whois_enabled=False,
                    sample_interval=5.0,
                    agent_signal_enabled=True,
                    agent_status_path=path,
                )
                self.addCleanup(controller.shutdown)
                controller.start()

                def legacy_resolve(
                    tokens,
                    action,
                    duration,
                    scope="app",
                    ignore_stale=False,
                    _service=service,
                ):
                    wanted = {int(token) for token in tokens}
                    matched = [
                        info
                        for info in _service.pending
                        if info.token in wanted
                    ]
                    first = next(
                        info for info in matched if info.token == 1
                    )
                    _service.pending = [
                        info
                        for info in _service.pending
                        if info.token != 1
                    ]
                    rule = build_rule(
                        first.connection, action, duration, scope="app"
                    )
                    result = OperationResult(True, rule=rule)
                    if include_count:
                        result.resolved_tokens = 1
                    return result

                service.resolve_pending = legacy_resolve
                result = controller.resolve_pending(
                    [1, 2], "deny", "always"
                )
                self.assertTrue(result.ok)
                self.assertEqual(controller._agent_awaiting_confirm, {1})
                self.assertNotIn(2, controller._agent_removed_tokens)
                status = agent_signal.read_status(path)
                self.assertIsNotNone(status)
                self.assertTrue(status["waiting_for_approval"])
                self.assertEqual(
                    {entry["token"] for entry in status["pending"]},
                    {1, 2},
                )
                controller.on_core_event(
                    "pending_confirmed",
                    {"token": 1, "rule": result.rule},
                )
                status2 = agent_signal.read_status(path)
                self.assertIsNotNone(status2)
                self.assertTrue(status2["waiting_for_approval"])
                self.assertEqual(
                    [entry["token"] for entry in status2["pending"]], [2]
                )
                self.assertEqual(
                    status2["last_decision"]["token"], 1
                )
                self.assertEqual(
                    status2["last_decision"]["action"], "deny"
                )

    def _run_wait_with_delayed_confirmation(
        self, action: str, duration: str, expected_code: int, expected_outcome: str
    ) -> None:
        info = _pending_info(token=1, created=time.time())
        self.service.pending = [info]
        controller = self._controller()
        state = {"calls": 0, "rule": None, "mid": None}

        def fake_sleep(_seconds):
            state["calls"] += 1
            if state["calls"] == 1:
                result = controller.resolve_pending(
                    [1], action, duration
                )
                self.assertTrue(result.ok)
                state["rule"] = result.rule
                state["mid"] = agent_signal.read_status(self.status_path)
            elif state["calls"] == 3:
                controller.on_core_event(
                    "pending_confirmed",
                    {"token": 1, "rule": state["rule"]},
                )
            elif state["calls"] > 10:
                raise AssertionError("wait did not resolve")

        with mock.patch.object(
            agent_signal.time, "sleep", side_effect=fake_sleep
        ):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = agent_signal.run_wait_cli(
                    True, 2.0, 0.01, self.status_path
                )
        self.assertEqual(code, expected_code)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], expected_outcome)
        self.assertEqual(payload["state"], "idle")
        mid = state["mid"]
        self.assertIsNotNone(mid)
        self.assertTrue(mid["waiting_for_approval"])
        self.assertEqual(mid["pending_count"], 1)
        self.assertEqual(mid["pending"][0]["token"], 1)
        self.assertEqual(mid["recent_decisions"], [])

    def test_agent_wait_deny_waits_through_confirmation_window(self):
        self._run_wait_with_delayed_confirmation(
            "deny", "always", 3, "denied"
        )

    def test_agent_wait_allow_waits_through_confirmation_window(self):
        self._run_wait_with_delayed_confirmation(
            "allow", "once", 0, "allowed"
        )


class StatusCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = _make_tempdir()
        self.addCleanup(self.tempdir.cleanup)
        self.temp = self.tempdir.name
        self.path = os.path.join(
            self.temp, "gatekeeper", "agent-status.json"
        )

    def test_not_running_idle_and_pending_exit_codes_and_json(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_status_cli(True, self.path)
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "not_running")
        self.assertEqual(payload["outcome"], "none")
        self.assertFalse(payload["gatekeeper"]["running"])
        self.assertFalse(payload["waiting_for_approval"])
        self.assertEqual(payload["pending_count"], 0)
        self.assertEqual(payload["pending"], [])
        self.assertEqual(payload["recent_decisions"], [])

        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_status_cli(False, self.path)
        self.assertEqual(code, 0)
        self.assertIn("no pending approval requests", out.getvalue())

        _write_status_payload(self.path, pending=[], recent_decisions=[])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_status_cli(True, self.path)
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "idle")
        self.assertFalse(payload["waiting_for_approval"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_status_cli(False, self.path)
        self.assertEqual(code, 0)
        self.assertEqual(
            out.getvalue().strip(),
            "Gatekeeper: no pending approval requests.",
        )

        _write_status_payload(self.path, pending=[_pending_info(token=1)])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_status_cli(True, self.path)
        self.assertEqual(code, 75)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "waiting_for_approval")
        self.assertEqual(payload["outcome"], "pending")
        self.assertTrue(payload["waiting_for_approval"])
        self.assertEqual(payload["pending_count"], 1)
        self.assertEqual(payload["pending"][0]["token"], 1)

        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_status_cli(False, self.path)
        self.assertEqual(code, 75)
        text = out.getvalue()
        self.assertIn("WAITING FOR USER APPROVAL", text)
        self.assertIn("not a network failure", text)
        self.assertIn(
            "curl is waiting for user approval to reach example.com", text
        )

    def test_wait_no_pending_returns_immediately_without_sleeping(self):
        with mock.patch("gatekeeper.agent_signal.time.sleep") as sleep:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = agent_signal.run_wait_cli(True, None, 0.01, self.path)
            self.assertEqual(code, 0)
            sleep.assert_not_called()
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], "none")
        self.assertEqual(payload["state"], "not_running")

        _write_status_payload(self.path, pending=[], recent_decisions=[])
        with mock.patch("gatekeeper.agent_signal.time.sleep") as sleep:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = agent_signal.run_wait_cli(True, None, 0.01, self.path)
            self.assertEqual(code, 0)
            sleep.assert_not_called()
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], "none")
        self.assertEqual(payload["state"], "idle")

    def _transition_after(self, delay, *, action=None, decisions=None):
        def worker():
            time.sleep(delay)
            if decisions is None:
                recent = []
                if action is not None:
                    recent = [
                        {
                            "token": 1,
                            "at": time.time(),
                            "action": action,
                            "duration": "once",
                            "app": "curl",
                            "host": "example.com",
                        }
                    ]
            else:
                recent = decisions
            _write_status_payload(
                self.path, pending=[], recent_decisions=recent
            )

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        return thread

    def test_wait_returns_allowed_when_pending_clears_with_allow(self):
        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        thread = self._transition_after(0.05, action="allow")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(True, 2.0, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], "allowed")
        self.assertEqual(payload["state"], "idle")

        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        thread = self._transition_after(0.05, action="allow")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(False, 2.0, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 0)
        text = out.getvalue()
        self.assertIn("WAITING FOR USER APPROVAL", text)
        self.assertIn("approved", text.lower())

    def test_wait_returns_denied_on_deny_or_reject(self):
        for action in ("deny", "reject"):
            with self.subTest(action=action):
                _write_status_payload(
                    self.path, pending=[_pending_info(token=1)]
                )
                thread = self._transition_after(0.05, action=action)
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    code = agent_signal.run_wait_cli(
                        True, 2.0, 0.01, self.path
                    )
                thread.join(timeout=2.0)
                self.assertEqual(code, 3)
                payload = json.loads(out.getvalue())
                self.assertEqual(payload["outcome"], "denied")
                self.assertEqual(payload["state"], "idle")

        _write_status_payload(self.path, pending=[_pending_info(token=1)])
        thread = self._transition_after(0.05, action="deny")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(False, 2.0, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 3)
        self.assertIn("denied", out.getvalue().lower())

    def test_wait_cleared_without_decision_and_timeout_pending(self):
        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        thread = self._transition_after(0.05, decisions=[])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(True, 2.0, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], "cleared")
        self.assertEqual(payload["state"], "idle")

        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        started = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(True, 0.12, 0.01, self.path)
        elapsed = time.monotonic() - started
        self.assertEqual(code, 75)
        self.assertLess(elapsed, 2.0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "waiting_for_approval")
        self.assertEqual(payload["outcome"], "pending")
        self.assertTrue(payload["waiting_for_approval"])

        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(False, 0.08, 0.01, self.path)
        self.assertEqual(code, 75)
        text = out.getvalue()
        self.assertIn("WAITING FOR USER APPROVAL", text)
        self.assertIn("timed out", text.lower())

    def test_wait_keyboard_interrupt_returns_130(self):
        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        with mock.patch(
            "gatekeeper.agent_signal.time.sleep",
            side_effect=KeyboardInterrupt,
        ):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = agent_signal.run_wait_cli(
                    False, 1.0, 0.01, self.path
                )
        self.assertEqual(code, 130)
        self.assertIn("interrupted", out.getvalue().lower())

    def test_wait_timeout_while_status_file_missing_does_not_succeed(self):
        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )

        def remove_later():
            time.sleep(0.04)
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass

        thread = threading.Thread(target=remove_later, daemon=True)
        thread.start()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(True, 0.18, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 75)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], "pending")
        self.assertEqual(payload["state"], "status_lost")
        self.assertTrue(payload["waiting_for_approval"])

        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        thread = threading.Thread(target=remove_later, daemon=True)
        thread.start()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(False, 0.15, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 75)
        self.assertIn("timed out", out.getvalue().lower())

    def test_wait_missing_status_reappearing_with_deny_returns_denied(self):
        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )

        def lose_then_decide():
            time.sleep(0.03)
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
            time.sleep(0.07)
            _write_status_payload(
                self.path,
                pending=[],
                recent_decisions=[
                    {
                        "token": 1,
                        "at": time.time(),
                        "action": "deny",
                        "duration": "always",
                        "app": "curl",
                        "host": "example.com",
                    }
                ],
            )

        thread = threading.Thread(target=lose_then_decide, daemon=True)
        thread.start()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = agent_signal.run_wait_cli(True, 2.0, 0.01, self.path)
        thread.join(timeout=2.0)
        self.assertEqual(code, 3)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["outcome"], "denied")
        self.assertEqual(payload["state"], "idle")

    def test_wait_validates_timeout_and_poll(self):
        _write_status_payload(
            self.path, pending=[_pending_info(token=1)]
        )
        for kwargs in (
            {"timeout": 0, "poll": 0.01},
            {"timeout": -1, "poll": 0.01},
            {"timeout": float("nan"), "poll": 0.01},
            {"timeout": float("inf"), "poll": 0.01},
            {"timeout": 1.0, "poll": 0},
            {"timeout": 1.0, "poll": -0.1},
            {"timeout": 1.0, "poll": float("nan")},
            {"timeout": 1.0, "poll": float("inf")},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    agent_signal.run_wait_cli(
                        True,
                        kwargs["timeout"],
                        kwargs["poll"],
                        self.path,
                    )


class ApplicationCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = _make_tempdir()
        self.addCleanup(self.tempdir.cleanup)
        self.temp = self.tempdir.name
        self.runtime = os.path.join(self.temp, "run")
        self.cache = os.path.join(self.temp, "cache")
        os.makedirs(self.runtime)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "XDG_RUNTIME_DIR": self.runtime,
                "XDG_CACHE_HOME": self.cache,
                "HOME": self.temp,
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_parser_options_defaults_and_validation(self):
        parser = application.build_parser()
        defaults = parser.parse_args([])
        self.assertFalse(defaults.agent_status)
        self.assertFalse(defaults.agent_wait)
        self.assertFalse(defaults.json)
        self.assertIsNone(defaults.timeout)
        self.assertEqual(defaults.poll, 0.25)

        parsed = parser.parse_args(
            [
                "--agent-wait",
                "--json",
                "--timeout",
                "1.5",
                "--poll",
                "0.5",
            ]
        )
        self.assertTrue(parsed.agent_wait)
        self.assertTrue(parsed.json)
        self.assertEqual(parsed.timeout, 1.5)
        self.assertEqual(parsed.poll, 0.5)

        for value in ("0", "-1", "nan", "inf", "-inf", "abc", "1e400"):
            with self.subTest(timeout=value):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as raised:
                        parser.parse_args(
                            ["--agent-wait", "--timeout", value]
                        )
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--timeout", err.getvalue())

        for value in ("0", "0.01", "-1", "nan", "inf", "61", "abc"):
            with self.subTest(poll=value):
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    with self.assertRaises(SystemExit) as raised:
                        parser.parse_args(["--agent-wait", "--poll", value])
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--poll", err.getvalue())

        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                parser.parse_args(["--agent-status", "--agent-wait"])
        self.assertEqual(raised.exception.code, 2)

    def test_main_rejects_agent_options_without_agent_mode(self):
        with mock.patch.object(
            application,
            "QApplication",
            side_effect=AssertionError("Qt must not start"),
        ):
            for argv, needle in (
                (["--json"], "--json"),
                (["--timeout", "5"], "--timeout"),
                (["--poll", "0.2"], "--poll"),
                (["--poll=0.2"], "--poll"),
                (["--agent-status", "--agent-wait"], "not allowed"),
            ):
                with self.subTest(argv=argv):
                    with contextlib.redirect_stderr(io.StringIO()) as err:
                        with self.assertRaises(SystemExit) as raised:
                            application.main(argv)
                    self.assertEqual(raised.exception.code, 2)
                    self.assertIn(needle, err.getvalue())

    def test_split_qt_args_preserves_agent_options(self):
        qt_args, app_args = application._split_qt_args(
            [
                "-platform",
                "offscreen",
                "--agent-wait",
                "--json",
                "--timeout",
                "2",
                "--poll",
                "0.5",
            ]
        )
        self.assertEqual(qt_args, ["-platform", "offscreen"])
        self.assertEqual(
            app_args,
            [
                "--agent-wait",
                "--json",
                "--timeout",
                "2",
                "--poll",
                "0.5",
            ],
        )

    def test_split_qt_args_double_dash_flag_aliases_and_reserved_app_flags(self):
        qt_args, app_args = application._split_qt_args(
            ["--reverse", "--debug"]
        )
        self.assertEqual(qt_args, ["--reverse"])
        self.assertEqual(app_args, ["--debug"])

        qt_args, app_args = application._split_qt_args(
            [
                "--widgetcount",
                "--widgetcount=1",
                "--nograb",
                "--dograb",
                "--sync",
                "--no-debug",
                "--debug",
                "--help",
                "--version",
                "-platform",
                "offscreen",
            ]
        )
        self.assertEqual(
            qt_args,
            [
                "--widgetcount",
                "--widgetcount=1",
                "--nograb",
                "--dograb",
                "--sync",
                "--no-debug",
                "-platform",
                "offscreen",
            ],
        )
        self.assertEqual(
            app_args,
            ["--debug", "--help", "--version"],
        )

    def test_main_agent_status_early_exit_without_qapplication(self):
        path = agent_signal.status_path()
        _write_status_payload(path, pending=[_pending_info(token=1)])

        with mock.patch.object(
            application,
            "QApplication",
            side_effect=AssertionError("QApplication must not start"),
        ), mock.patch("os.umask") as umask:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = application.main(["--agent-status", "--json"])
            self.assertEqual(code, 75)
            umask.assert_not_called()
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "waiting_for_approval")
        self.assertEqual(payload["outcome"], "pending")
        self.assertEqual(payload["pending_count"], 1)

        self.assertTrue(agent_signal.clear_status(path))
        with mock.patch.object(
            application,
            "QApplication",
            side_effect=AssertionError("QApplication must not start"),
        ):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = application.main(["--agent-status", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "not_running")
        self.assertFalse(payload["gatekeeper"]["running"])

    def test_main_agent_wait_early_exit_without_qapplication(self):
        path = agent_signal.status_path()
        _write_status_payload(path, pending=[_pending_info(token=1)])
        with mock.patch.object(
            application,
            "QApplication",
            side_effect=AssertionError("QApplication must not start"),
        ):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = application.main(
                    ["--agent-wait", "--json", "--timeout", "0.05", "--poll", "0.05"]
                )
        self.assertEqual(code, 75)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["state"], "waiting_for_approval")
        self.assertEqual(payload["outcome"], "pending")

    def test_subprocess_agent_status_works_headless(self):
        path = agent_signal.status_path()
        _write_status_payload(path, pending=[_pending_info(token=1)])
        env = os.environ.copy()
        for key in ("DISPLAY", "WAYLAND_DISPLAY", "QT_QPA_PLATFORM"):
            env.pop(key, None)
        env["XDG_RUNTIME_DIR"] = self.runtime
        env["XDG_CACHE_HOME"] = self.cache
        env["HOME"] = self.temp
        env["PYTHONPATH"] = str(_ROOT)
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "gatekeeper.gui.application",
                "--agent-status",
                "--json",
            ],
            cwd=str(_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 75, msg=result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["state"], "waiting_for_approval")
        self.assertEqual(payload["pending_count"], 1)


if __name__ == "__main__":
    unittest.main()
