"""Tests for the one-at-a-time prompt, block history, versioned apps, sizes
and quiet mode."""

from __future__ import annotations

import os
import re
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5 import QtGui, QtWidgets  # noqa: E402

import test_gui as fixture  # noqa: E402
from gatekeeper import appident, rules  # noqa: E402
from gatekeeper.blocklog import (  # noqa: E402
    REASON_NO_ANSWER,
    REASON_NOT_ASKED,
    REASON_RULE,
    BlockLog,
)
from gatekeeper.gui import main_window as mw  # noqa: E402
from gatekeeper.gui import pages, theme  # noqa: E402
from gatekeeper.gui.appinfo import app_info  # noqa: E402
from gatekeeper.gui.widgets import AppCard, EventRow  # noqa: E402
from gatekeeper.proto_bridge import ui_pb2  # noqa: E402
from tools.mock_daemon import make_connection  # noqa: E402

V1 = "/home/u/.local/share/claude/versions/2.1.358"
V2 = "/home/u/.local/share/claude/versions/2.2.0"


def _stats(misses=0, exe=None, hosts=None, ips=None, events=(), uptime=10):
    stats = ui_pb2.Statistics(rule_misses=misses, uptime=uptime)
    stats.by_executable.update(exe or {})
    stats.by_host.update(hosts or {})
    stats.by_address.update(ips or {})
    for conn, action in events:
        event = stats.events.add()
        event.connection.CopyFrom(conn)
        event.rule.name = "r1"
        event.rule.action = action
    return stats


class BlockLogTests(unittest.TestCase):
    def setUp(self):
        self.log = BlockLog()
        self.curl = make_connection("curl", "example.com")

    def _summary(self):
        return [(e.path, e.destination, e.reason, e.count) for e in self.log.entries()]

    def test_rule_blocks_are_merged_and_allows_ignored(self):
        events = [(self.curl, "deny"), (self.curl, "reject"), (self.curl, "allow")]
        self.assertTrue(self.log.add_stats("p", _stats(events=events), True, 1))
        self.assertEqual(
            self._summary(), [("/usr/bin/curl", "example.com", REASON_RULE, 2)]
        )

    def test_unasked_block_is_found_from_counters(self):
        # The first report only sets the starting point.
        self.assertFalse(
            self.log.add_stats("p", _stats(5, {"/a": 5}, {"x.com": 5}), True, 1)
        )
        # One permitted connection plus two that were never asked about.
        allowed = make_connection("curl", "ok.com")
        now = _stats(
            7,
            {"/a": 7, allowed.process_path: 1},
            {"x.com": 7, "ok.com": 1},
            events=[(allowed, "allow")],
        )
        self.assertTrue(self.log.add_stats("p", now, True, 2))
        self.assertEqual(self._summary(), [("/a", "x.com", REASON_NOT_ASKED, 2)])

    def test_site_is_not_guessed_when_two_apps_were_blocked(self):
        self.log.add_stats("p", _stats(), True, 1)
        self.log.add_stats(
            "p", _stats(2, {"/a": 1, "/b": 1}, {"x.com": 1, "y.com": 1}), True, 2
        )
        self.assertEqual(
            sorted(self._summary()),
            [("/a", "", REASON_NOT_ASKED, 1), ("/b", "", REASON_NOT_ASKED, 1)],
        )

    def test_allowing_default_and_daemon_restart_record_nothing(self):
        self.log.add_stats("p", _stats(), True, 1)
        self.assertFalse(self.log.add_stats("p", _stats(3, {"/a": 3}), False, 2))
        self.assertFalse(
            self.log.add_stats("p", _stats(1, {"/a": 1}, uptime=1), True, 3)
        )
        self.assertEqual(self.log.entries(), [])

    def test_timeout_is_counted_once_in_either_order(self):
        path = self.curl.process_path
        missed = SimpleNamespace(
            token=1, expired=True, connection=self.curl, missed_at=10.0
        )
        for stats_first in (True, False):
            with self.subTest(stats_first=stats_first):
                log = self.log = BlockLog()
                log.add_stats("p", _stats(), True, 1)
                steps = [
                    lambda: log.add_stats("p", _stats(1, {path: 1}), True, 10.5),
                    lambda: log.add_missed([missed], True, 10),
                ]
                for step in steps if stats_first else reversed(steps):
                    step()
                log.add_missed([missed], True, 11)
                # An unknown site is settled once no other counter followed.
                self.log.add_stats("p", _stats(1, {path: 1}), True, 20)
                self.assertEqual(
                    self._summary(), [(path, "example.com", REASON_NO_ANSWER, 1)]
                )


    def test_timeout_does_not_hide_a_block_to_another_site(self):
        path = self.curl.process_path
        self.log.add_stats("p", _stats(), True, 100)
        self.log.add_stats("p", _stats(1, {path: 1}, {"b.com": 1}), True, 118)
        missed = SimpleNamespace(
            token=1, expired=True, connection=self.curl, missed_at=120.0
        )
        self.log.add_missed([missed], True, 120)
        self.log.add_stats(
            "p", _stats(2, {path: 2}, {"b.com": 1, "example.com": 1}), True, 121
        )
        self.assertEqual(
            sorted(self._summary()),
            [
                (path, "b.com", REASON_NOT_ASKED, 1),
                (path, "example.com", REASON_NO_ANSWER, 1),
            ],
        )

    def test_timeout_with_unknown_sites_waits_for_the_next_counter(self):
        path = self.curl.process_path
        missed = SimpleNamespace(
            token=1, expired=True, connection=self.curl, missed_at=3.0
        )
        two = _stats(2, {path: 1, "/b": 1}, {"b.com": 1, "z.com": 1})
        for counter_follows, left in ((True, 1), (False, 0)):
            log = BlockLog()
            log.add_stats("p", _stats(), True, 1)
            log.add_stats("p", two, True, 2)
            log.add_missed([missed], True, 3)
            if counter_follows:
                log.add_stats(
                    "p",
                    _stats(
                        3,
                        {path: 2, "/b": 1},
                        {"b.com": 1, "z.com": 1, "example.com": 1},
                    ),
                    True,
                    4,
                )
            log.add_stats("p", two, True, 20)
            entries = [e for e in log.entries() if e.path == path]
            self.assertEqual(
                sum(e.count for e in entries if e.reason == REASON_NOT_ASKED), left
            )
            self.assertEqual(
                sum(e.count for e in entries if e.reason == REASON_NO_ANSWER), 1
            )

    def test_site_must_account_for_every_block(self):
        self.log.add_stats("p", _stats(), True, 1)
        self.log.add_stats(
            "p",
            _stats(2, {"/curl": 2}, {"b.com": 1}, {"192.0.2.1": 1, "192.0.2.2": 1}),
            True,
            2,
        )
        self.assertEqual(self._summary(), [("/curl", "", REASON_NOT_ASKED, 2)])

    def test_timeout_is_not_counted_again_when_events_were_lost(self):
        path = self.curl.process_path
        self.log.add_stats("p", _stats(), True, 1)
        missed = SimpleNamespace(
            token=1, expired=True, connection=self.curl, missed_at=2.0
        )
        self.log.add_missed([missed], True, 2)
        self.log.add_stats("p", _stats(1, {"/allowed": 4, path: 1}), True, 3)
        self.assertEqual(
            self._summary(), [(path, "example.com", REASON_NO_ANSWER, 1)]
        )

    def test_lost_events_never_blame_an_allowed_app(self):
        self.log.add_stats("p", _stats(), True, 1)
        self.log.add_stats("p", _stats(1, {"/allowed": 4, "/curl": 1}), True, 2)
        self.assertEqual(self._summary(), [("", "", REASON_NOT_ASKED, 1)])


class VersionedAppTests(unittest.TestCase):
    def test_name_and_identity_ignore_the_version(self):
        self.assertEqual(app_info(V1).name, "Claude Code")
        self.assertEqual(rules.friendly_app_name(V1), "Claude Code")
        self.assertEqual(
            appident.app_identity_key(V1), appident.app_identity_key(V2)
        )

    def test_pattern_covers_versions_and_nothing_else(self):
        pattern = appident.any_version_pattern(V1)
        self.assertEqual(appident.any_version_pattern(pattern), pattern)
        self.assertTrue(rules._regex_pattern_safe(pattern))
        for path in (V1, V2):
            self.assertRegex(path, pattern)
        for path in (
            V1 + "/evil",
            V1 + ".evil",
            "/tmp" + V1,
            V1.replace("2.1.358", "evil"),
            V1.replace("/u/", "/other/"),
            V1.replace(".local", "xlocal"),
        ):
            self.assertIsNone(re.search(pattern, path), path)
        for path in ("/usr/bin/curl", "/usr/bin/2.1.358", "/tmp" + V1, "^/usr/bin/curl$", ""):
            self.assertEqual(appident.any_version_pattern(path), "")

    def test_only_lasting_answers_cover_other_versions(self):
        conn = make_connection("curl", "example.com")
        conn.process_path = V1
        always = rules.build_rule(conn, "allow", "always")
        self.assertEqual(always.operator.type, "regexp")
        self.assertTrue(
            rules.rule_matches_fields(always, {"process_path": V2})
        )
        once = rules.build_rule(conn, "allow", "once")
        self.assertEqual(once.operator.type, "simple")
        self.assertEqual(once.operator.data, V1)
        self.assertIn("only version 2.1.358", rules.rule_sentence(once))


class CalmPromptTests(fixture._GuiTestBase):
    def _ask(self, *apps):
        futures = []
        for app in apps:
            futures.append(
                self.daemon.send_askrule(make_connection(app, f"{app}.example.com"))
            )
            fixture._wait_until(
                self.app, lambda: len(self.controller.pending) >= len(futures)
            )
        fixture._pump(self.app, 150)
        return futures

    def setUp(self):
        super().setUp()
        self.connect_daemon()
        self.controller.worker.stop()
        fixture._pump(self.app, 100)
        self.page = self.window.activity_page

    def _card(self):
        self.assertEqual(len(self.page._pending_cards), 1)
        return self.page._pending_cards[0]

    def test_one_prompt_with_position_skip_and_real_counter(self):
        self._ask("curl", "wget", "krunner")
        self.assertIn("(3)", self.page._filter_buttons["waiting"].text())
        seen = []
        for index in (1, 2, 3, 1):
            card = self._card()
            self.assertEqual(card._position_label.text(), f"{index} of 3 waiting")
            seen.append(card.group.group_key)
            self.card_buttons(card)["Skip ›"].click()
            fixture._pump(self.app, 30)
        self.assertEqual(len(set(seen)), 3)
        self.assertEqual(seen[0], seen[3])
        self.assertEqual(len(self.controller.pending), 3)

        self.page._filter_buttons["waiting"].click()
        rows = self.page.event_holder.findChildren(EventRow)
        self.assertEqual(len(rows), 3)
        rows[2].action_button.click()
        self.assertEqual(self._card().group.group_key, seen[2])

    def test_next_prompt_ignores_a_double_click(self):
        futures = self._ask("curl", "wget")
        self.card_buttons(self._card())["Allow once"].click()
        following = self.card_buttons(self._card())["Allow once"]
        self.assertFalse(following.isEnabled())
        following.click()
        futures[0].result(timeout=4)
        self.assertEqual(len(self.controller.pending), 1)
        fixture._pump(self.app, pages.PROMPT_HOLD_MS + 150)
        self.assertTrue(self.card_buttons(self._card())["Allow once"].isEnabled())

    def test_rebuild_keeps_picks_hold_and_focus(self):
        self._ask("curl", "wget")
        card = self._card()
        picked = card._scope_combo.count() - 1
        scope = card._scope_combo.itemData(picked)
        self.assertNotEqual(scope, card._scope_combo.itemData(0))
        card._scope_combo.setCurrentIndex(picked)
        card._details_btn.setChecked(True)
        card._detail_sig = None
        self.page._rebuild_pending()
        again = self._card()
        self.assertIsNot(again, card)
        self.assertEqual(again._scope_combo.currentData(), scope)
        self.assertTrue(again._details_btn.isChecked())
        # The pop-out dialog starts from the same picks.
        again.activated.emit()
        dialog = self.page._decision_dialog
        self.assertEqual(dialog._scope_combo.currentData(), scope)
        dialog.close()
        # Skipping away and back keeps it too, and keeps the keyboard there.
        self.window.activateWindow()
        again._skip_btn.setFocus()
        fixture._pump(self.app, 50)
        again._skip_btn.click()
        other = self._card()
        self.assertEqual(other._scope_combo.currentIndex(), 0)
        self.assertIs(self.app.focusWidget(), other._skip_btn)
        other._skip_btn.click()
        self.assertEqual(self._card()._scope_combo.currentData(), scope)
        # A rebuild during the double-click pause must not end the pause.
        self.card_buttons(self._card())["Allow once"].click()
        self._card()._detail_sig = None
        self.page._rebuild_pending()
        allow = self.card_buttons(self._card())["Allow once"]
        self.assertFalse(allow.isEnabled())
        self._card().activated.emit()
        self.assertIsNone(self.page._decision_dialog)
        fixture._pump(self.app, pages.PROMPT_HOLD_MS + 150)
        self.assertTrue(self.card_buttons(self._card())["Allow once"].isEnabled())

    def test_history_does_not_move_under_the_pointer(self):
        stats = self.controller._block_log
        stats.add_stats("p", _stats(), True, 1)
        stats.add_stats("p", _stats(1, {"/usr/bin/wget": 1}), True, 2)
        self.page._filter_buttons["history"].click()

        def titles():
            return [
                r.title_label.full_text()
                if hasattr(r.title_label, "full_text")
                else r.accessibleName()
                for r in self.page.event_holder.findChildren(EventRow)
            ]

        before = titles()
        self.assertEqual(len(before), 1)
        stats.add_stats(
            "p", _stats(2, {"/usr/bin/wget": 1, "/usr/bin/nc": 1}), True, 3
        )
        with mock.patch.object(self.page, "_event_list_hovered", return_value=True):
            self.page._rebuild_connections()
            self.page.refresh_favicons()
            self.assertEqual(titles(), before)
            # Hiding details must never wait for the pointer.
            self.controller.set_mask(True)
            self.page._rebuild_connections()
            self.assertEqual(len(titles()), 2)
            self.assertIn("Hidden destination", titles()[0])
        self.controller.set_mask(False)
        self.page._rebuild_connections()
        self.assertEqual(len(titles()), 2)

    def test_red_only_when_time_is_short_or_remote_access(self):
        self._ask("curl")
        card = self._card()
        self.assertEqual(card.objectName(), "PromptCard")
        # The text must use the width, and the whole prompt must fit.
        self.assertGreater(card._title_label.width(), card.width() * 0.7)
        self.assertLessEqual(
            card.height(), self.page.pending_scroll.viewport().height()
        )
        now = time.time()
        card.group.representative.deadline = now + 120
        card.update_elapsed(now)
        self.assertEqual(card.objectName(), "PromptCard")
        card.update_elapsed(now + 100)
        self.assertEqual(card.objectName(), "PendingCard")
        self.assertEqual(card._time_label.text(), "0:20 left")
        self._ask("sshd")
        self.page._on_park_toggled(card.group.group_key)
        self.assertEqual(self._card().objectName(), "PendingCard")

    def test_history_lists_blocks_and_opens_the_permission(self):
        conn = make_connection("krunner", "kde.org")
        stats = _stats(events=[(conn, "deny")])
        stats.events[0].rule.name = "deny-krunner"
        self.controller.on_core_event("ping", {"peer": "p", "stats": stats})
        self.assertIn("(1)", self.page._filter_buttons["history"].text())
        self.page._filter_buttons["history"].click()
        row = self.page.event_holder.findChild(EventRow)
        self.assertIn("kde.org", row.title_label.full_text())
        self.assertEqual(row.action_button.text(), "Open permission")
        row.action_button.click()
        fixture._pump(self.app, 100)
        self.assertIs(self.window.stack.currentWidget(), self.window.permissions_page)

        self.window._select_page(0)
        self.controller.set_mask(True)
        fixture._pump(self.app, 50)
        row = self.page.event_holder.findChild(EventRow)
        self.assertNotIn("kde.org", row.title_label.full_text())
        self.page.clear_history_btn.click()
        self.assertEqual(self.controller.block_history(), [])

    def test_unasked_app_can_be_allowed_from_history(self):
        with mock.patch.object(
            self.controller.service, "default_action", return_value="reject"
        ):
            for stats in (_stats(), _stats(1, {"/usr/bin/wget": 1}, {"a.org": 1})):
                self.controller.on_core_event("ping", {"peer": "p", "stats": stats})
        self.page._filter_buttons["history"].click()
        row = self.page.event_holder.findChild(EventRow)
        self.assertEqual(row.action_button.text(), "Always allow app")
        row.action_button.click()
        fixture._wait_until(
            self.app,
            lambda: self.controller.app_permission_state("/usr/bin/wget") == "allowed",
        )

    def test_apps_page_treats_versions_as_one_app(self):
        conn = make_connection("curl", "example.com")
        conn.process_path = V1
        old = rules.build_rule(conn, "allow", "until restart")
        old.duration = "always"
        self.assertTrue(self.controller.service.add_rule(old).ok)
        fixture._wait_until(
            self.app, lambda: any(r.name == old.name for r in self.controller.rules)
        )
        pattern = appident.any_version_pattern(V1)
        entry = next(
            a for a in self.window.apps_page._build_apps() if a["key"] == pattern
        )
        self.assertEqual((entry["name"], len(entry["rules"])), ("Claude Code", 1))
        # Blocking must win over, and not rewrite, the one-version permission.
        self.window.apps_page._on_master_requested(V1, "blocked")
        fixture._wait_until(
            self.app,
            lambda: self.controller.app_permission_state(pattern) == "blocked",
        )
        kept = next(r for r in self.controller.rules if r.name == old.name)
        self.assertEqual((kept.action, kept.operator.data), ("allow", V1))
        self.assertFalse(kept.enabled)

    def test_app_card_is_one_line(self):
        data = {
            "key": "/a", "identifier": "/a", "icon_ident": "/a", "args": [],
            "name": "App", "description": "", "rules": [], "live": [],
            "pending_count": 0, "state": "waiting",
        }
        card = AppCard(data)
        card.resize(800, card.sizeHint().height())
        # Less than two text lines plus the padding, at any font size.
        line = card._name_label.fontMetrics().height()
        self.assertLess(card.sizeHint().height(), 2 * line + 24)
        self.assertTrue(card._badge_label.isHidden())
        card.update_data(dict(data, pending_count=1))
        self.assertFalse(card._badge_label.isHidden())

    def test_shield_button_reaches_every_protection_action(self):
        window = self.window
        actions = window.protection_pill.menu().actions()
        for action in (
            window.timed_bypass_action,
            window.bypass_action,
            window.restart_action,
        ):
            self.assertIn(action, actions)
        self.assertTrue(window.timed_bypass_action.isVisible())
        self.assertFalse(window.restart_action.isVisible())
        window._on_status_changed({"connected": False})
        self.assertTrue(window.restart_action.isVisible())

    def test_sidebar_only_warns_when_not_protected(self):
        self.assertTrue(self.window.sidebar_status.isHidden())
        self.window._on_status_changed({"connected": False})
        self.assertFalse(self.window.sidebar_status.isHidden())

    def test_quiet_mode_holds_popups_and_ends_by_itself(self):
        clock = [1000.0]
        with mock.patch.object(mw, "_bypass_clock", lambda: clock[0]), mock.patch.object(
            self.window, "_notify_pending_groups"
        ) as notify:
            self.window.start_quiet_mode(60)
            self._ask("curl")
            fixture._pump(self.app, 350)
            notify.assert_not_called()
            self.assertIn("1 decision waiting", self.window.tray.toolTip())
            self.assertIn("Quiet mode", self.window.tray.toolTip())
            self.assertFalse(self.window.quiet_btn.isHidden())
            clock[0] += 3599
            self.window._on_quiet_tick()
            self.assertTrue(self.window.is_quiet())
            clock[0] += 1
            self.window._on_quiet_tick()
            self.assertFalse(self.window.is_quiet())
            self.assertTrue(self.window.quiet_btn.isHidden())
            notify.assert_called()

    def test_size_choices_are_saved_and_reversible(self):
        settings = self.window.settings_page
        before = self.app.font().pointSizeF()

        def restore():
            theme.set_sizes()
            theme.apply_theme(self.app)

        self.addCleanup(restore)
        settings.text_size_combo.setCurrentIndex(1)
        settings.density_combo.setCurrentIndex(1)
        self.assertEqual(self.settings.value("ui/text_size"), "large")
        self.assertEqual(self.settings.value("ui/density"), "comfortable")
        self.assertAlmostEqual(self.app.font().pointSizeF(), before * 1.2, places=1)
        theme.apply_theme(self.app)  # must not grow again
        self.assertAlmostEqual(self.app.font().pointSizeF(), before * 1.2, places=1)
        settings.text_size_combo.setCurrentIndex(0)
        self.assertAlmostEqual(self.app.font().pointSizeF(), before, places=1)


if __name__ == "__main__":
    unittest.main()
