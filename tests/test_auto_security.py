"""Security regression tests using the real GatekeeperService/controller."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from PyQt5 import QtWidgets  # noqa: E402
from PyQt5.QtCore import QSettings  # noqa: E402

from gatekeeper.daemon_server import GatekeeperService  # noqa: E402
from gatekeeper.gui import controller as controller_module  # noqa: E402
from gatekeeper.gui.controller import (  # noqa: E402
    CoreBridge,
    GatekeeperController,
)
from gatekeeper.proto_bridge import (  # noqa: E402
    ACTION_ALLOW,
    DURATION_ONCE,
    clone,
    ui_pb2,
)
from tools.mock_daemon import make_connection  # noqa: E402


class _Context:
    def __init__(self, peer: str):
        self._peer = peer

    def peer(self) -> str:
        return self._peer

    def is_active(self) -> bool:
        return True

    def add_callback(self, _callback) -> bool:
        return True


def _subscribe(service: GatekeeperService, peer: str) -> None:
    service.Subscribe(
        ui_pb2.ClientConfig(
            id=1,
            name="test",
            version="1.6.9",
            isFirewallRunning=True,
            config="{}",
        ),
        _Context(peer),
    )
    node = service._nodes.get(peer)
    if node is not None:
        node.online = True


class _StaleRaceService(GatekeeperService):
    """Real service that loses a token between snapshot and resolve."""

    def __init__(self):
        super().__init__()
        self.stale_tokens: set[int] = set()
        self.last_result = None

    def resolve_pending(
        self,
        tokens,
        action,
        duration,
        scope="app",
        ignore_stale=False,
    ):
        token_list = list(tokens)
        stale = [token for token in token_list if token in self.stale_tokens]
        for token in stale:
            self.stale_tokens.discard(token)
            self._cancel_pending_ask(token)
        result = super().resolve_pending(
            tokens,
            action,
            duration,
            scope=scope,
            ignore_stale=ignore_stale,
        )
        self.last_result = result
        if (
            result is not None
            and getattr(result, "ok", False)
            and getattr(result, "resolved_token_ids", None) is None
        ):
            # Before the core exposes resolved_token_ids, emulate the exact
            # IDs for this controlled race so the controller path is tested.
            live = [token for token in token_list if token not in stale]
            if live:
                result.resolved_token_ids = live
        return result


class RealServiceAutoSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QtWidgets.QApplication.instance() or QtWidgets.QApplication([])

    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self._settings_seq = 0

    def _make_controller(self, service: GatekeeperService) -> GatekeeperController:
        self._settings_seq += 1
        settings = QSettings(
            os.path.join(self.tempdir.name, f"settings-{self._settings_seq}.ini"),
            QSettings.IniFormat,
        )
        controller = GatekeeperController(
            service,
            CoreBridge(),
            "unix:///tmp/gatekeeper-auto-security-test.sock",
            settings=settings,
            whois_enabled=False,
            sample_interval=10.0,
        )
        self.addCleanup(controller.shutdown)
        return controller

    @staticmethod
    def _conn(path="/usr/bin/curl", host="127.0.0.1"):
        return make_connection(path, host)

    def test_real_service_unknown_and_unsubscribed_peers_fail_closed(self):
        service = GatekeeperService()
        controller = self._make_controller(service)
        self.assertIsNone(controller._rules_for_peer("unix:never-seen"))
        self.assertIsNone(controller._rules_for_peer(""))

        peer = "unix:test-unsubscribed"
        _subscribe(service, peer)
        service._nodes[peer].subscribed = False
        controller2 = self._make_controller(service)
        self.assertIsNone(controller2._rules_for_peer(peer))

        service._nodes[peer].subscribed = True
        service._nodes[peer].online = False
        controller3 = self._make_controller(service)
        self.assertIsNone(controller3._rules_for_peer(peer))

    def test_real_service_mixed_stale_live_tokens_deferred_audit(self):
        peer = "unix:test-peer"
        service = _StaleRaceService()
        _subscribe(service, peer)
        conn = self._conn()
        ctx = _Context(peer)
        reg1 = service._ask_register(conn, ctx)
        reg2 = service._ask_register(conn, ctx)
        self.assertIsNotNone(reg1)
        self.assertIsNotNone(reg2)
        token1, entry1, peer1, conn1, group_key1 = reg1
        token2, _entry2, _peer2, _conn2, _group_key2 = reg2
        self.assertEqual(peer1, peer)
        service.stale_tokens.add(token2)
        controller = self._make_controller(service)
        emitted = []
        controller.pending_confirmed.connect(lambda rule: emitted.append(rule))
        with mock.patch.object(controller_module.LOG, "info") as log_info:
            controller.set_auto_config(enabled=True, allow_loopback=True)
            result = service.last_result
            self.assertIsNotNone(result)
            self.assertTrue(result.ok)
            self.assertEqual(result.resolved_tokens, 1)
            # Nothing is logged/audited before the matching confirmation.
            self.assertEqual(controller.auto_decisions(), [])
            self.assertFalse(log_info.called)
            self.assertEqual(set(controller._pending_auto_records), {token1})
            self.assertEqual(controller._auto_tokens, {token1})
            rule = entry1.decision
            self.assertIsNotNone(rule)
            self.assertEqual(rule.action, ACTION_ALLOW)
            self.assertEqual(rule.duration, DURATION_ONCE)
            controller.on_core_event(
                "pending_confirmed",
                {"peer": peer, "token": token1, "rule": clone(rule)},
            )
            decisions = controller.auto_decisions()
            self.assertEqual(len(decisions), 1)
            self.assertEqual(decisions[0].tokens, (token1,))
            self.assertEqual(decisions[0].code, "loopback")
            self.assertTrue(log_info.called)
            self.assertEqual(emitted, [])
            self.assertEqual(controller._auto_tokens, set())
        # The cancelled/stale token was never auto-logged or suppressed.
        self.assertNotIn(token2, controller._auto_tokens)

    def test_real_service_cancelled_delivery_drops_audit_and_toast(self):
        peer = "unix:test-peer"
        service = GatekeeperService()
        _subscribe(service, peer)
        conn = self._conn()
        ctx = _Context(peer)
        registered = service._ask_register(conn, ctx)
        self.assertIsNotNone(registered)
        token, entry, peer_value, connection, group_key = registered
        controller = self._make_controller(service)
        emitted = []
        controller.pending_confirmed.connect(lambda rule: emitted.append(rule))
        with mock.patch.object(controller_module.LOG, "info") as log_info:
            controller.set_auto_config(enabled=True, allow_loopback=True)
            rule = entry.decision
            self.assertIsNotNone(rule)
            self.assertIn(token, controller._pending_auto_records)
            # Real service records the decided-but-undelivered AskRule as missed.
            service._record_missed_cancelled(
                entry, token, peer_value, connection, group_key, rule.name
            )
            controller.on_core_event("missed_changed", [])
            self.assertEqual(controller._pending_auto_records, {})
            self.assertEqual(controller._auto_tokens, set())
            controller.on_core_event(
                "pending_confirmed",
                {"peer": peer, "token": token, "rule": clone(rule)},
            )
            self.assertEqual(controller.auto_decisions(), [])
            self.assertFalse(log_info.called)
            self.assertEqual(emitted, [])


if __name__ == "__main__":
    unittest.main()
