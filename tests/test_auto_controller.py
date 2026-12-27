"""Focused tests for automatic decisions, strict settings and helper trust.

Run with:
    QT_QPA_PLATFORM=offscreen python3 -m unittest tests.test_auto_controller -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PyQt5 import QtWidgets  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402

from gatekeeper import autopolicy  # noqa: E402
from gatekeeper.daemon_server import OperationResult, PendingInfo  # noqa: E402
from gatekeeper.gui import controller as controller_module  # noqa: E402
from gatekeeper.gui.controller import (  # noqa: E402
    CoreBridge,
    GatekeeperController,
    _strict_bool_setting,
    _trusted_helper_path,
)
from gatekeeper.proto_bridge import (  # noqa: E402
    ACTION_ALLOW,
    ACTION_DENY,
    DURATION_ALWAYS,
    DURATION_ONCE,
    clone,
)
from gatekeeper.rules import build_rule, normalize_domain  # noqa: E402
from tools.mock_daemon import make_connection  # noqa: E402


def _pump(app, ms: float = 60.0) -> None:
    end = time.monotonic() + ms / 1000.0
    while time.monotonic() < end:
        app.processEvents()
        time.sleep(0.005)


class FakeService:
    """Small service double supporting per-peer rules and pending replay."""

    def __init__(self):
        self.rules_by_peer: dict[object, list] = {}
        self.rule_errors: set = set()
        self.get_rules_calls: list = []
        self.pending: list[PendingInfo] = []
        self.missed: list = []
        self.resolve_calls: list = []
        self.resolve_impl = None
        self.resolve_groups_impl = None
        self.added_rules: list = []
        self.add_rule_calls: int = 0
        self.status = {
            "connected": True,
            "protected": True,
            "subscribed": True,
            "peer": "unix:///tmp/fake.sock",
            "rules": [],
        }

    def get_rules(self, peer=None):
        self.get_rules_calls.append(peer)
        if peer in self.rule_errors:
            raise RuntimeError("rules unavailable")
        return [clone(rule) for rule in self.rules_by_peer.get(peer, [])]

    def get_missed(self):
        return list(self.missed)

    def pending_snapshot(self):
        return [clone_info(item) for item in self.pending]

    def primary_status(self):
        return dict(self.status)

    def add_rule(self, rule, peer=None, allow_timed=False):
        self.add_rule_calls += 1
        self.added_rules.append(clone(rule))
        return OperationResult(True, rule=clone(rule))

    def _default_rule_for(self, conn, action, duration, scope):
        return build_rule(conn, action, duration, scope=scope)

    def resolve_pending(
        self,
        tokens,
        action,
        duration,
        scope="app",
        ignore_stale=False,
    ):
        token_list = list(tokens)
        self.resolve_calls.append(
            {
                "tokens": token_list,
                "action": action,
                "duration": duration,
                "scope": scope,
                "ignore_stale": ignore_stale,
            }
        )
        if self.resolve_impl is not None:
            return self.resolve_impl(
                self, token_list, action, duration, scope, ignore_stale
            )
        wanted = {int(token) for token in token_list}
        matched = [item for item in self.pending if item.token in wanted]
        if not matched:
            if ignore_stale:
                result = OperationResult(True, rule=None)
                result.resolved_tokens = 0
                return result
            return OperationResult(False, "That request is no longer waiting")
        rule = self._default_rule_for(
            matched[0].connection, action, duration, scope
        )
        self.pending = [item for item in self.pending if item.token not in wanted]
        result = OperationResult(True, rule=rule)
        result.resolved_tokens = len(matched)
        result.rules = [rule]
        return result

    def resolve_pending_groups(
        self,
        token_groups,
        action,
        duration,
        scope="app",
        ignore_stale=False,
    ):
        groups = [list(group) for group in token_groups]
        if self.resolve_groups_impl is not None:
            return self.resolve_groups_impl(
                self, groups, action, duration, scope, ignore_stale
            )
        requested = {int(t) for group in groups for t in group}
        matched = [item for item in self.pending if item.token in requested]
        if not matched:
            result = OperationResult(True, rule=None)
            result.resolved_tokens = 0
            result.resolved_groups = 0
            result.rules = []
            return result
        rule = self._default_rule_for(
            matched[0].connection, action, duration, scope
        )
        self.pending = [item for item in self.pending if item.token not in requested]
        result = OperationResult(True, rule=rule)
        result.resolved_tokens = len(matched)
        result.resolved_groups = len(groups)
        result.rules = [rule]
        return result


def clone_info(info: PendingInfo) -> PendingInfo:
    return PendingInfo(
        token=info.token,
        peer=info.peer,
        connection=clone(info.connection),
        created=info.created,
        group_key=info.group_key,
    )


def _pending_info(conn, token=1, peer="unix:///tmp/fake.sock", group_key=None):
    if group_key is None:
        group_key = (
            peer,
            str(getattr(conn, "process_path", "") or ""),
            int(getattr(conn, "user_id", 0) or 0),
            normalize_domain(str(getattr(conn, "dst_host", "") or "")),
            str(getattr(conn, "dst_ip", "") or ""),
            int(getattr(conn, "dst_port", 0) or 0),
            str(getattr(conn, "protocol", "") or "").lower(),
        )
    return PendingInfo(
        token=token,
        peer=peer,
        connection=clone(conn),
        created=float(token),
        group_key=group_key,
    )


def _conn(path="/usr/bin/curl", host="example.com", **overrides):
    base = make_connection(path, host)
    conn = clone(base)
    for name, value in overrides.items():
        if name == "process_args":
            del conn.process_args[:]
            conn.process_args.extend(list(value))
        else:
            setattr(conn, name, value)
    return conn


def _allow_once_rule(conn=None, action=ACTION_ALLOW, duration=DURATION_ONCE):
    target = conn or _conn("/usr/bin/curl", "example.com")
    return build_rule(target, action, duration, scope="app")


def _confirm_token(
    controller,
    token,
    *,
    rule=None,
    action=ACTION_ALLOW,
    duration=DURATION_ONCE,
    peer=None,
):
    if rule is None:
        rule = _allow_once_rule(action=action, duration=duration)
    payload = {"token": token, "rule": rule}
    if peer is not None:
        payload["peer"] = peer
    controller.on_core_event("pending_confirmed", payload)
    return rule


class ControllerTestBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.settings_path = os.path.join(self.tempdir.name, "gatekeeper.ini")
        self.settings = QSettings(self.settings_path, QSettings.IniFormat)
        self.service = FakeService()
        self.bridge = CoreBridge()
        self.controller = self._make_controller(self.service, self.settings)

    def _make_controller(self, service, settings, *, whois_enabled=True):
        controller = GatekeeperController(
            service,
            CoreBridge(),
            "unix:///tmp/fake.sock",
            settings=settings,
            whois_enabled=whois_enabled,
            sample_interval=5.0,
        )
        self.addCleanup(controller.shutdown)
        return controller


class StrictSettingTests(ControllerTestBase):
    def test_strict_bool_parser_accepts_only_explicit_values(self):
        for value in (True, 1, 1.0, "true", "TRUE", "True", "1"):
            with self.subTest(value=value):
                self.assertTrue(_strict_bool_setting(value, False))
        for value in (False, 0, 0.0, "false", "FALSE", "False", "0"):
            with self.subTest(value=value):
                self.assertFalse(_strict_bool_setting(value, True))
        for value in ("off", "no", "on", "yes", "maybe", "", "true ", " 1", 2, -1, 0.5, None):
            with self.subTest(value=value):
                self.assertFalse(_strict_bool_setting(value, False))
                self.assertTrue(_strict_bool_setting(value, True))

    def test_new_controller_defaults_every_class_off(self):
        config = self.controller.auto_config
        self.assertFalse(config.enabled)
        self.assertFalse(config.allow_loopback)
        self.assertFalse(config.allow_standard_processes)
        self.assertFalse(config.learn)
        self.assertFalse(self.controller.mask)

    def test_invalid_persisted_strings_never_enable_settings(self):
        settings = QSettings(
            os.path.join(self.tempdir.name, "invalid.ini"), QSettings.IniFormat
        )
        settings.setValue("auto/enabled", "off")
        settings.setValue("auto/loopback", "yes")
        settings.setValue("auto/standard_processes", "maybe")
        settings.setValue("auto/learn", "NO")
        settings.setValue("privacy/mask", "off")
        settings.sync()
        controller = self._make_controller(self.service, settings)
        self.assertFalse(controller.auto_config.enabled)
        self.assertFalse(controller.auto_config.allow_loopback)
        self.assertFalse(controller.auto_config.allow_standard_processes)
        self.assertFalse(controller.auto_config.learn)
        self.assertFalse(controller.mask)

    def test_valid_persisted_values_load(self):
        settings = QSettings(
            os.path.join(self.tempdir.name, "valid.ini"), QSettings.IniFormat
        )
        settings.setValue("auto/enabled", "TRUE")
        settings.setValue("auto/loopback", "1")
        settings.setValue("auto/standard_processes", "false")
        settings.setValue("auto/learn", "0")
        settings.setValue("privacy/mask", "True")
        settings.sync()
        controller = self._make_controller(self.service, settings)
        self.assertTrue(controller.auto_config.enabled)
        self.assertTrue(controller.auto_config.allow_loopback)
        self.assertFalse(controller.auto_config.allow_standard_processes)
        self.assertFalse(controller.auto_config.learn)
        self.assertTrue(controller.mask)

    def test_mask_gates_resolver_lookups_initial_and_toggled(self):
        self.assertTrue(self.controller.resolver.lookups_enabled)
        self.controller.set_mask(True)
        self.assertFalse(self.controller.resolver.lookups_enabled)
        self.controller.set_mask(False)
        self.assertTrue(self.controller.resolver.lookups_enabled)

        settings = QSettings(
            os.path.join(self.tempdir.name, "masked.ini"), QSettings.IniFormat
        )
        settings.setValue("privacy/mask", "1")
        settings.sync()
        masked = self._make_controller(self.service, settings)
        self.assertTrue(masked.mask)
        self.assertFalse(masked.resolver.lookups_enabled)
        masked.set_mask(False)
        self.assertTrue(masked.resolver.lookups_enabled)

        # Explicit --no-whois must remain disabled even when the mask is off.
        no_whois = self._make_controller(
            self.service,
            QSettings(
                os.path.join(self.tempdir.name, "no_whois.ini"),
                QSettings.IniFormat,
            ),
            whois_enabled=False,
        )
        self.assertFalse(no_whois.resolver.lookups_enabled)
        no_whois.set_mask(False)
        self.assertFalse(no_whois.resolver.lookups_enabled)

    def test_malformed_learned_entries_are_skipped_on_load(self):
        settings = QSettings(
            os.path.join(self.tempdir.name, "learned.ini"), QSettings.IniFormat
        )
        valid = {
            "app_key": "/usr/bin/curl",
            "app_path": "/usr/bin/curl",
            "app_label": "curl",
            "destination": "example.com",
            "port": 443,
            "protocol": "tcp",
            "added_at": 10.0,
            "peer": "unix:///tmp/fake.sock",
        }
        malformed = [
            {**valid, "destination": ""},
            {**valid, "port": 70000},
            {**valid, "port": -1},
            {**valid, "port": "bad"},
            {**valid, "protocol": "tcp/udp"},
            {**valid, "protocol": "x" * 20},
            {key: value for key, value in valid.items() if key != "peer"},
            {**valid, "peer": ""},
            "not-a-dict",
        ]
        settings.setValue(
            "auto/learned", json.dumps([valid, *malformed])
        )
        settings.sync()
        controller = self._make_controller(self.service, settings)
        learned = controller.learned_allows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].destination, "example.com")
        self.assertEqual(learned[0].peer, "unix:///tmp/fake.sock")


class LookupHelperTrustTests(ControllerTestBase):
    def _make_fake_bin_dir(self):
        bin_dir = os.path.join(self.tempdir.name, "fake-bin")
        os.mkdir(bin_dir)
        for name in ("whois", "getent"):
            path = os.path.join(bin_dir, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(path, 0o755)
        return bin_dir

    def test_fake_binaries_in_inherited_path_never_create_allow_rules(self):
        bin_dir = self._make_fake_bin_dir()
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = bin_dir
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        service = FakeService()
        controller = self._make_controller(service, self.settings)
        controller.worker.resolver.enabled = True
        with mock.patch(
            "gatekeeper.autopolicy.is_trusted_system_executable",
            return_value=False,
        ):
            self.assertEqual(controller._lookup_helper_paths(), [])
            controller._ensure_lookup_helpers_async()
            _pump(self.app, 120)
            self.assertEqual(service.added_rules, [])
            self.assertEqual(service.add_rule_calls, 0)

    def test_helper_resolution_uses_absolute_system_dirs_not_path(self):
        bin_dir = self._make_fake_bin_dir()
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = bin_dir
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        netcommon_patch = (
            mock.patch.object(
                controller_module.netcommon, "trusted_helper_path", None
            )
            if hasattr(controller_module.netcommon, "trusted_helper_path")
            else nullcontext()
        )
        with netcommon_patch, mock.patch.object(
            controller_module, "_HELPER_SEARCH_DIRS", ("/usr/bin",)
        ), mock.patch(
            "gatekeeper.autopolicy.is_trusted_system_executable",
            side_effect=lambda path: path == "/usr/bin/whois",
        ):
            resolved = _trusted_helper_path("whois")
        self.assertEqual(resolved, "/usr/bin/whois")
        self.assertNotIn(bin_dir, resolved)
        # Path separators/names are rejected outright.
        self.assertEqual(_trusted_helper_path("../whois"), "")
        self.assertEqual(_trusted_helper_path(""), "")


class AutoPolicyControllerTests(ControllerTestBase):
    def test_rule_read_failure_skips_group_instead_of_substituting_empty_rules(self):
        peer = "unix:///tmp/fake.sock"
        self.service.rule_errors.add(peer)
        self.service.pending.append(
            _pending_info(_conn("/usr/bin/curl", "127.0.0.1"), token=1, peer=peer)
        )
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        self.assertEqual(self.service.resolve_calls, [])
        self.assertEqual(self.controller.auto_decisions(), [])
        self.assertEqual(len(self.service.pending), 1)

    def test_rules_are_fetched_per_peer(self):
        local = "unix:///tmp/fake.sock"
        remote = "ipv4:10.1.2.3:5555"
        loop_local = _conn("/usr/bin/curl", "127.0.0.1")
        loop_remote = _conn("/usr/bin/curl", "127.0.0.1")
        deny_local = build_rule(loop_local, ACTION_DENY, DURATION_ALWAYS, scope="app")
        self.service.rules_by_peer[local] = [deny_local]
        self.service.rules_by_peer[remote] = []
        self.service.pending.extend(
            [
                _pending_info(loop_local, token=1, peer=local),
                _pending_info(loop_remote, token=2, peer=remote),
            ]
        )
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        self.assertIn(local, self.service.get_rules_calls)
        self.assertIn(remote, self.service.get_rules_calls)
        # Deferred audit: nothing is committed until confirmation arrives.
        self.assertEqual(self.controller.auto_decisions(), [])
        _confirm_token(self.controller, 2, peer=remote)
        decisions = self.controller.auto_decisions()
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].tokens, (2,))
        self.assertEqual(len(self.service.pending), 1)
        self.assertEqual(self.service.pending[0].token, 1)

    def test_one_unavailable_peer_does_not_block_other_peer_auto_allow(self):
        local = "unix:///tmp/fake.sock"
        remote = "ipv4:10.1.2.3:5555"
        self.service.rule_errors.add(remote)
        self.service.pending.extend(
            [
                _pending_info(_conn("/usr/bin/curl", "127.0.0.1"), token=1, peer=local),
                _pending_info(_conn("/usr/bin/curl", "127.0.0.1"), token=2, peer=remote),
            ]
        )
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        self.assertEqual(self.controller.auto_decisions(), [])
        _confirm_token(self.controller, 1, peer=local)
        decisions = self.controller.auto_decisions()
        self.assertEqual([record.tokens for record in decisions], [(1,)])
        self.assertEqual([item.token for item in self.service.pending], [2])

    def test_standard_process_trust_only_for_local_unix_peer(self):
        local = "unix:///tmp/fake.sock"
        remote = "ipv4:10.1.2.3:5555"
        conn = _conn("/usr/bin/systemd-resolved", "example.com")
        with mock.patch(
            "gatekeeper.autopolicy.is_trusted_system_executable",
            return_value=True,
        ):
            self.service.pending.append(
                _pending_info(conn, token=1, peer=remote)
            )
            self.controller.set_auto_config(
                enabled=True, allow_standard_processes=True
            )
            self.assertEqual(self.controller.auto_decisions(), [])
            self.assertEqual(len(self.service.pending), 1)

            self.service.pending.clear()
            self.service.pending.append(
                _pending_info(conn, token=2, peer=local)
            )
            self.controller._apply_auto_policy()
        self.assertEqual(self.controller.auto_decisions(), [])
        _confirm_token(self.controller, 2, peer=local)
        decisions = self.controller.auto_decisions()
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].code, autopolicy.STANDARD_PROCESS)
        self.assertEqual(decisions[0].tokens, (2,))

    def test_remote_access_tools_are_not_auto_allowed_or_learned(self):
        peer = "unix:///tmp/fake.sock"
        ssh = _conn(
            "/usr/bin/ssh",
            "127.0.0.1",
            process_args=["/usr/bin/ssh", "user@127.0.0.1"],
        )
        self.service.pending.append(_pending_info(ssh, token=1, peer=peer))
        self.controller.set_auto_config(
            enabled=True,
            allow_loopback=True,
            allow_standard_processes=True,
            learn=True,
        )
        self.assertEqual(self.service.resolve_calls, [])
        self.assertEqual(self.controller.auto_decisions(), [])
        # Manual Allow once must not learn a remote-access tool either.
        result = self.controller.resolve_pending(
            [1], ACTION_ALLOW, DURATION_ONCE
        )
        self.assertTrue(result.ok)
        self.controller.on_core_event(
            "pending_confirmed",
            {"token": 1, "rule": result.rule},
        )
        self.assertEqual(self.controller.learned_allows(), [])

    def test_auto_stale_or_ruleless_results_are_not_logged_or_suppressed(self):
        peer = "unix:///tmp/fake.sock"
        self.service.pending.append(
            _pending_info(_conn("/usr/bin/curl", "127.0.0.1"), token=1, peer=peer)
        )

        def stale(service, tokens, action, duration, scope, ignore_stale):
            result = OperationResult(True, rule=None)
            result.resolved_tokens = 0
            return result

        self.service.resolve_impl = stale
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        self.assertEqual(self.service.resolve_calls[-1]["ignore_stale"], True)
        self.assertEqual(self.controller.auto_decisions(), [])
        self.assertEqual(self.controller._auto_tokens, set())

        # ok=True with a rule but missing resolved_tokens is equally untrusted.
        self.service.resolve_impl = lambda *args: OperationResult(
            True, rule=build_rule(_conn(), ACTION_ALLOW, DURATION_ONCE)
        )
        self.controller._apply_auto_policy()
        self.assertEqual(self.controller.auto_decisions(), [])
        self.assertEqual(self.controller._auto_tokens, set())

        # ok=True with resolved_tokens=0/rule None must not clear pending or log.
        self.service.resolve_impl = lambda *args: OperationResult(True)
        self.controller._apply_auto_policy()
        self.assertEqual(self.controller.auto_decisions(), [])
        self.assertEqual(self.controller._auto_tokens, set())
        self.assertEqual(len(self.service.pending), 1)

    def test_auto_partial_stale_resolution_only_logs_resolved_tokens(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/usr/bin/curl", "127.0.0.1")
        key = ("group",)
        self.service.pending.extend(
            [
                _pending_info(conn, token=1, peer=peer, group_key=key),
                _pending_info(conn, token=2, peer=peer, group_key=key),
            ]
        )

        def partial(service, tokens, action, duration, scope, ignore_stale):
            # Simulate token 2 becoming stale/cancelled after the live check:
            # only token 1 is resolved, token 2 remains waiting.
            service.pending = [item for item in service.pending if item.token != 1]
            rule = build_rule(conn, ACTION_ALLOW, DURATION_ONCE)
            result = OperationResult(True, rule=rule)
            result.resolved_tokens = 1
            return result

        self.service.resolve_impl = partial
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        # Deferred until the matching Allow+Once confirmation arrives.
        self.assertEqual(self.controller.auto_decisions(), [])
        self.assertEqual(set(self.controller._pending_auto_records), {1})
        self.assertEqual(self.controller._auto_tokens, {1})
        emitted = []
        self.controller.pending_confirmed.connect(lambda rule: emitted.append(rule))
        _confirm_token(self.controller, 1, peer=peer)
        decisions = self.controller.auto_decisions()
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].tokens, (1,))
        self.assertEqual(self.controller._auto_tokens, set())
        self.assertEqual(self.controller._pending_auto_records, {})
        # Auto-allowed tokens never emit the manual "Allowed once" toast.
        self.assertEqual(emitted, [])

    def test_cancelled_event_clears_auto_token_and_pending_learn(self):
        entry = autopolicy.LearnedAllow(
            app_key="/usr/bin/curl",
            app_path="/usr/bin/curl",
            app_label="curl",
            destination="example.com",
            port=443,
            protocol="tcp",
        )
        self.controller._auto_tokens.add(7)
        self.controller._pending_learn[8] = entry
        self.controller.on_core_event(
            "pending_removed",
            {"token": 7, "reason": "cancelled", "missed": True},
        )
        self.controller.on_core_event(
            "pending_removed",
            {"token": 8, "reason": "cancelled", "missed": True},
        )
        self.assertEqual(self.controller._auto_tokens, set())
        self.assertEqual(self.controller._pending_learn, {})

        self.controller._auto_tokens.add(9)
        self.controller._pending_learn[10] = entry
        missed_info = _pending_info(_conn(), token=9)
        self.service.missed.append(missed_info)
        self.service.missed.append(_pending_info(_conn(), token=10))
        self.controller.on_core_event("missed_changed", [])
        self.assertEqual(self.controller._auto_tokens, set())
        self.assertEqual(self.controller._pending_learn, {})

    def test_auto_log_redacts_destination_when_masked(self):
        peer = "unix:///tmp/fake.sock"
        self.service.pending.append(
            _pending_info(
                _conn("/usr/bin/systemd-resolved", "example.com"),
                token=1,
                peer=peer,
            )
        )
        self.controller.set_mask(True)
        with mock.patch(
            "gatekeeper.autopolicy.is_trusted_system_executable",
            return_value=True,
        ), mock.patch.object(controller_module.LOG, "info") as log_info:
            self.controller.set_auto_config(
                enabled=True, allow_standard_processes=True
            )
            # Deferred audit: no log entry is emitted before confirmation.
            self.assertFalse(log_info.called)
            _confirm_token(self.controller, 1, peer=peer)
            self.assertTrue(log_info.called)
        logged = " ".join(str(arg) for arg in log_info.call_args[0])
        self.assertNotIn("example.com", logged)
        self.assertIn("Hidden destination", logged)
        self.assertNotIn("/usr/bin/systemd-resolved", logged)
        self.assertIn("Hidden app", logged)

    def test_auto_log_redacts_process_path_and_script_when_masked(self):
        peer = "unix:///tmp/fake.sock"
        script = "/home/user/private/secret-script.py"
        conn = _conn(
            "/usr/bin/python3",
            "127.0.0.1",
            process_args=["python3", script],
            dst_host="",
            dst_ip="127.0.0.1",
        )
        self.service.pending.append(_pending_info(conn, token=1, peer=peer))
        self.controller.set_mask(True)
        with mock.patch.object(controller_module.LOG, "info") as log_info:
            self.controller.set_auto_config(enabled=True, allow_loopback=True)
            self.assertFalse(log_info.called)
            _confirm_token(self.controller, 1, peer=peer)
            self.assertTrue(log_info.called)
        logged = " ".join(str(arg) for arg in log_info.call_args[0])
        self.assertNotIn("127.0.0.1", logged)
        self.assertNotIn("/usr/bin/python3", logged)
        self.assertNotIn("secret-script.py", logged)
        self.assertNotIn(script, logged)
        self.assertIn("Hidden destination", logged)
        self.assertIn("Hidden app", logged)

    def test_learned_entry_waits_for_pending_confirmed(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/opt/firefox/firefox-bin", "example.com")
        self.service.pending.append(_pending_info(conn, token=1, peer=peer))
        self.controller.set_auto_config(enabled=True, learn=True)
        result = self.controller.resolve_pending([1], ACTION_ALLOW, DURATION_ONCE)
        self.assertTrue(result.ok)
        self.assertEqual(self.controller.learned_allows(), [])
        self.assertIn(1, self.controller._pending_learn)
        self.controller.on_core_event(
            "pending_confirmed", {"token": 1, "rule": result.rule}
        )
        learned = self.controller.learned_allows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].destination, "example.com")
        self.assertEqual(learned[0].peer, peer)
        self.assertEqual(self.controller._pending_learn, {})

    def test_cancelled_or_stale_allow_once_never_learns(self):
        peer = "unix:///tmp/fake.sock"
        self.controller.set_auto_config(enabled=True, learn=True)
        conn = _conn("/opt/firefox/firefox-bin", "example.org")
        self.service.pending.append(_pending_info(conn, token=2, peer=peer))
        result = self.controller.resolve_pending([2], ACTION_ALLOW, DURATION_ONCE)
        self.assertTrue(result.ok)
        self.assertEqual(self.controller.learned_allows(), [])
        # Cancelled before the AskRule RPC delivered the decision.
        self.controller.on_core_event(
            "pending_removed",
            {"token": 2, "reason": "cancelled", "missed": True},
        )
        self.controller.on_core_event(
            "pending_confirmed", {"token": 2, "rule": result.rule}
        )
        self.assertEqual(self.controller.learned_allows(), [])

        # Stale result with resolved_tokens=0 and no rule learns nothing.
        self.service.pending.append(_pending_info(conn, token=3, peer=peer))

        def stale(service, tokens, action, duration, scope, ignore_stale):
            result = OperationResult(True, rule=None)
            result.resolved_tokens = 0
            return result

        self.service.resolve_impl = stale
        result = self.controller.resolve_pending([3], ACTION_ALLOW, DURATION_ONCE)
        self.assertTrue(result.ok)
        self.assertIsNone(result.rule)
        self.assertEqual(self.controller.learned_allows(), [])
        self.controller.on_core_event(
            "pending_confirmed",
            {
                "token": 3,
                "rule": build_rule(conn, ACTION_ALLOW, DURATION_ONCE),
            },
        )
        self.assertEqual(self.controller.learned_allows(), [])

    def test_resolve_pending_groups_defers_learned_until_confirmation(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/opt/firefox/firefox-bin", "example.net")
        self.service.pending.append(_pending_info(conn, token=4, peer=peer))
        self.controller.set_auto_config(enabled=True, learn=True)
        result = self.controller.resolve_pending_groups(
            [[4]], ACTION_ALLOW, DURATION_ONCE
        )
        self.assertTrue(result.ok)
        self.assertEqual(self.controller.learned_allows(), [])
        self.assertIn(4, self.controller._pending_learn)
        self.controller.on_core_event(
            "pending_confirmed", {"token": 4, "rule": result.rule}
        )
        learned = self.controller.learned_allows()
        self.assertEqual([entry.destination for entry in learned], ["example.net"])
        self.assertEqual(learned[0].peer, peer)

    def test_rules_for_peer_rejects_none_and_non_list_results(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/usr/bin/curl", "127.0.0.1")
        for index, bad in enumerate(
            (None, "not-a-list", {"rules": []}, ("not", "a", "list"), 42)
        ):
            with self.subTest(bad=bad):
                self.controller.set_auto_config(enabled=False)
                self.service.pending = [
                    _pending_info(conn, token=index + 1, peer=peer)
                ]
                self.service.resolve_calls.clear()
                with mock.patch.object(
                    self.service, "get_rules", return_value=bad
                ):
                    self.assertIsNone(self.controller._rules_for_peer(peer))
                    self.controller.set_auto_config(
                        enabled=True, allow_loopback=True
                    )
                self.assertEqual(self.service.resolve_calls, [])
                self.assertEqual(len(self.service.pending), 1)
                self.assertEqual(self.controller.auto_decisions(), [])

    def test_auto_audit_deferred_and_forged_confirmation_rejected(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/usr/bin/curl", "127.0.0.1")
        self.service.pending.append(_pending_info(conn, token=1, peer=peer))
        emitted = []
        self.controller.pending_confirmed.connect(lambda rule: emitted.append(rule))
        with mock.patch.object(controller_module.LOG, "info") as log_info:
            self.controller.set_auto_config(enabled=True, allow_loopback=True)
            self.assertEqual(self.controller.auto_decisions(), [])
            self.assertFalse(log_info.called)
            self.assertIn(1, self.controller._pending_auto_records)

            # Forged deny confirmation: no audit record, no log, no toast.
            _confirm_token(
                self.controller,
                1,
                action=ACTION_DENY,
                duration=DURATION_ONCE,
                peer=peer,
            )
            self.assertEqual(self.controller.auto_decisions(), [])
            self.assertEqual(self.controller._pending_auto_records, {})
            self.assertEqual(self.controller._auto_tokens, set())
            self.assertFalse(log_info.called)
            self.assertEqual(emitted, [])

            # Forged always confirmation: still no audit record.
            self.service.pending.append(
                _pending_info(conn, token=2, peer=peer)
            )
            self.controller._apply_auto_policy()
            self.assertIn(2, self.controller._pending_auto_records)
            _confirm_token(
                self.controller,
                2,
                action=ACTION_ALLOW,
                duration=DURATION_ALWAYS,
                peer=peer,
            )
            self.assertEqual(self.controller.auto_decisions(), [])
            self.assertEqual(self.controller._pending_auto_records, {})
            self.assertFalse(log_info.called)
            self.assertEqual(emitted, [])

            # Proper Allow+Once confirmation commits exactly one record.
            self.service.pending.append(
                _pending_info(conn, token=3, peer=peer)
            )
            self.controller._apply_auto_policy()
            _confirm_token(self.controller, 3, peer=peer)
            decisions = self.controller.auto_decisions()
            self.assertEqual(len(decisions), 1)
            self.assertEqual(decisions[0].tokens, (3,))
            self.assertEqual(decisions[0].code, autopolicy.LOOPBACK)
            self.assertTrue(log_info.called)
            self.assertEqual(emitted, [])

    def test_cancelled_auto_delivery_drops_candidate_and_late_confirmation(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/usr/bin/curl", "127.0.0.1")
        self.service.pending.append(_pending_info(conn, token=1, peer=peer))
        emitted = []
        self.controller.pending_confirmed.connect(lambda rule: emitted.append(rule))
        with mock.patch.object(controller_module.LOG, "info") as log_info:
            self.controller.set_auto_config(enabled=True, allow_loopback=True)
            self.assertIn(1, self.controller._pending_auto_records)
            self.controller.on_core_event(
                "pending_removed",
                {"token": 1, "reason": "cancelled", "missed": True},
            )
            self.assertEqual(self.controller._pending_auto_records, {})
            self.assertEqual(self.controller._auto_tokens, set())
            _confirm_token(self.controller, 1, peer=peer)
            self.assertEqual(self.controller.auto_decisions(), [])
            self.assertFalse(log_info.called)
            self.assertEqual(emitted, [])

            # Missed-token reaping drops the candidate as well.
            self.service.pending.append(
                _pending_info(conn, token=2, peer=peer)
            )
            self.controller._apply_auto_policy()
            self.assertIn(2, self.controller._pending_auto_records)
            self.service.missed.append(
                _pending_info(conn, token=2, peer=peer)
            )
            self.controller.on_core_event("missed_changed", [])
            self.assertEqual(self.controller._pending_auto_records, {})
            self.assertEqual(self.controller._auto_tokens, set())
            _confirm_token(self.controller, 2, peer=peer)
            self.assertEqual(self.controller.auto_decisions(), [])
            self.assertFalse(log_info.called)
            self.assertEqual(emitted, [])

    def test_auto_uses_resolved_token_ids_for_exact_subset(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/usr/bin/curl", "127.0.0.1")
        key = ("group",)
        self.service.pending.extend(
            [
                _pending_info(conn, token=1, peer=peer, group_key=key),
                _pending_info(conn, token=2, peer=peer, group_key=key),
            ]
        )

        def exact(service, tokens, action, duration, scope, ignore_stale):
            # Both tokens have left the pending map, which makes a pending
            # diff ambiguous; only resolved_token_ids identifies token 1.
            service.pending = []
            rule = build_rule(conn, ACTION_ALLOW, DURATION_ONCE, scope=scope)
            result = OperationResult(True, rule=rule)
            result.resolved_tokens = 1
            result.resolved_token_ids = [1]
            return result

        self.service.resolve_impl = exact
        self.controller.set_auto_config(enabled=True, allow_loopback=True)
        self.assertEqual(self.service.resolve_calls[-1]["tokens"], [1, 2])
        self.assertEqual(set(self.controller._pending_auto_records), {1})
        self.assertEqual(self.controller._auto_tokens, {1})
        self.assertEqual(self.controller.auto_decisions(), [])
        _confirm_token(self.controller, 1, peer=peer)
        decisions = self.controller.auto_decisions()
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].tokens, (1,))

    def test_auto_malformed_resolved_token_ids_fail_closed(self):
        peer = "unix:///tmp/fake.sock"
        conn = _conn("/usr/bin/curl", "127.0.0.1")
        for index, bad_ids in enumerate(("bad", [99], [1, 1], [], [True])):
            with self.subTest(bad_ids=bad_ids):
                self.controller.set_auto_config(enabled=False)
                self.service.pending = [
                    _pending_info(conn, token=1, peer=peer)
                ]

                def malformed(
                    service,
                    tokens,
                    action,
                    duration,
                    scope,
                    ignore_stale,
                    _ids=bad_ids):
                    rule = build_rule(conn, ACTION_ALLOW, DURATION_ONCE, scope=scope)
                    result = OperationResult(True, rule=rule)
                    result.resolved_tokens = 1
                    result.resolved_token_ids = _ids
                    return result

                self.service.resolve_impl = malformed
                self.controller.set_auto_config(enabled=True, allow_loopback=True)
                self.assertEqual(self.controller.auto_decisions(), [])
                self.assertEqual(self.controller._pending_auto_records, {})
                self.assertEqual(self.controller._auto_tokens, set())

    def test_queue_learn_entries_uses_resolved_token_ids(self):
        peer = "unix:///tmp/fake.sock"

        def entry(destination):
            return autopolicy.LearnedAllow(
                app_key="/usr/bin/curl",
                app_path="/usr/bin/curl",
                app_label="curl",
                destination=destination,
                port=443,
                protocol="tcp",
                added_at=1.0,
                peer=peer,
            )

        candidates = {
            1: entry("one.example"),
            2: entry("two.example"),
        }
        result = OperationResult(True, rule=_allow_once_rule())
        result.resolved_tokens = 1
        result.resolved_token_ids = [2]
        self.controller._queue_learn_entries(
            candidates, [1, 2], result, ignore_stale=True
        )
        self.assertEqual(set(self.controller._pending_learn), {2})
        self.assertEqual(
            self.controller._pending_learn[2].destination, "two.example"
        )
        # Malformed/unknown resolved IDs fail closed and clear stale entries.
        bad = OperationResult(True, rule=_allow_once_rule())
        bad.resolved_tokens = 1
        bad.resolved_token_ids = [1, 99]
        self.controller._queue_learn_entries(
            candidates, [1, 2], bad, ignore_stale=True
        )
        self.assertEqual(self.controller._pending_learn, {})

    def test_pending_confirmed_rejects_deny_or_always_for_learned_allow(self):
        peer = "unix:///tmp/fake.sock"
        self.controller.set_auto_config(enabled=True, learn=True)
        entry = autopolicy.LearnedAllow(
            app_key="/opt/firefox/firefox-bin",
            app_path="/opt/firefox/firefox-bin",
            app_label="Firefox",
            destination="example.com",
            port=443,
            protocol="tcp",
            added_at=1.0,
            peer=peer,
        )
        emitted = []
        self.controller.pending_confirmed.connect(lambda rule: emitted.append(rule))
        for token, action, duration in (
            (10, ACTION_DENY, DURATION_ONCE),
            (11, ACTION_ALLOW, DURATION_ALWAYS),
        ):
            self.controller._pending_learn[token] = entry
            _confirm_token(
                self.controller,
                token,
                action=action,
                duration=duration,
                peer=peer,
            )
            self.assertEqual(self.controller.learned_allows(), [])
            self.assertNotIn(token, self.controller._pending_learn)
        self.assertEqual(len(emitted), 2)
        # A valid Allow+Once confirmation records the peer-scoped entry.
        self.controller._pending_learn[12] = entry
        _confirm_token(
            self.controller,
            12,
            action=ACTION_ALLOW,
            duration=DURATION_ONCE,
            peer=peer,
        )
        learned = self.controller.learned_allows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].peer, peer)
        self.assertEqual(self.controller._pending_learn, {})
        self.assertEqual(len(emitted), 3)

    def test_learned_allow_is_peer_scoped(self):
        self.controller.set_auto_config(enabled=True, learn=True)
        local = "unix:///tmp/fake.sock"
        remote = "ipv4:10.1.2.3:5555"
        conn = _conn("/opt/firefox/firefox-bin", "example.com")
        self.service.pending.append(
            _pending_info(conn, token=1, peer=local)
        )
        result = self.controller.resolve_pending(
            [1], ACTION_ALLOW, DURATION_ONCE
        )
        self.assertTrue(result.ok)
        _confirm_token(self.controller, 1, rule=result.rule, peer=local)
        learned = self.controller.learned_allows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].peer, local)

        # Same app+destination on another peer must not match the local entry.
        self.service.pending.append(
            _pending_info(conn, token=2, peer=remote)
        )
        self.controller._apply_auto_policy()
        self.assertEqual(len(self.service.resolve_calls), 1)
        self.assertEqual([item.token for item in self.service.pending], [2])
        self.assertEqual(self.controller.auto_decisions(), [])

        # Learning the remote peer's Allow once creates a separate entry.
        result = self.controller.resolve_pending(
            [2], ACTION_ALLOW, DURATION_ONCE
        )
        self.assertTrue(result.ok)
        _confirm_token(self.controller, 2, rule=result.rule, peer=remote)
        learned = self.controller.learned_allows()
        self.assertEqual(len(learned), 2)
        self.assertEqual({entry.peer for entry in learned}, {local, remote})

        # The remote peer's learned entry auto-allows its matching request.
        self.service.pending.append(
            _pending_info(conn, token=3, peer=remote)
        )
        self.controller._apply_auto_policy()
        self.assertEqual(len(self.service.resolve_calls), 3)
        _confirm_token(self.controller, 3, peer=remote)
        decisions = self.controller.auto_decisions()
        self.assertEqual(len(decisions), 1)
        self.assertEqual(decisions[0].tokens, (3,))
        self.assertEqual(decisions[0].code, autopolicy.LEARNED)

    def test_generic_launcher_allow_once_is_not_learned(self):
        peer = "unix:///tmp/fake.sock"
        self.controller.set_auto_config(enabled=True, learn=True)
        conn = _conn(
            "/usr/bin/env",
            "example.com",
            process_args=["env", "curl", "https://example.com"],
        )
        self.service.pending.append(_pending_info(conn, token=1, peer=peer))
        result = self.controller.resolve_pending(
            [1], ACTION_ALLOW, DURATION_ONCE
        )
        self.assertTrue(result.ok)
        self.assertEqual(self.controller._pending_learn, {})
        _confirm_token(self.controller, 1, rule=result.rule, peer=peer)
        self.assertEqual(self.controller.learned_allows(), [])

    def test_early_confirmation_before_learn_queue_is_buffered(self):
        peer = "unix:///tmp/fake.sock"
        self.controller.set_auto_config(enabled=True, learn=True)
        conn = _conn("/opt/firefox/firefox-bin", "example.com")
        self.service.pending.append(_pending_info(conn, token=1, peer=peer))
        controller = self.controller

        def racing_resolve(service, tokens, action, duration, scope, ignore_stale):
            rule = build_rule(conn, action, duration, scope=scope)
            service.pending = []
            # Simulate pending_confirmed arriving before resolve_pending()
            # returns and queues the learned candidate.
            controller.on_core_event(
                "pending_confirmed",
                {"token": 1, "rule": rule, "peer": peer},
            )
            result = OperationResult(True, rule=rule)
            result.resolved_tokens = 1
            result.resolved_token_ids = [1]
            return result

        self.service.resolve_impl = racing_resolve
        result = self.controller.resolve_pending([1], ACTION_ALLOW, DURATION_ONCE)
        self.assertTrue(result.ok)
        learned = self.controller.learned_allows()
        self.assertEqual(len(learned), 1)
        self.assertEqual(learned[0].peer, peer)
        self.assertEqual(self.controller._pending_learn, {})
        self.assertEqual(self.controller._early_learn_confirm, {})


if __name__ == "__main__":
    unittest.main()
