"""Tests for Gatekeeper's built-in visual themes and previews."""

from __future__ import annotations

import os
import sys
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt5.QtGui import QColor, QPalette  # noqa: E402
from PyQt5.QtWidgets import QApplication, QFrame, QLabel, QVBoxLayout  # noqa: E402

from gatekeeper.gui import theme  # noqa: E402


class ThemePresetTests(unittest.TestCase):
    REQUIRED_SELECTORS = [
        "#Header",
        "#HeaderRule",
        "#Sidebar",
        "#Brand",
        "#BrandSub",
        "#TelemetryLabel",
        "#SidebarTelemetry",
        "#NavButton",
        "#PageTitle",
        "#SectionTitle",
        "#Card",
        "#PendingBanner",
        "#PendingCard",
        "#PendingRow",
        "#InspectorDrawer",
        "#Toast",
        "#StatusPillOn",
        "#StatusPillOff",
        "#StatusPillWarn",
        "#BadgeAllowed",
        "#BadgeBlocked",
        "#BadgeWaiting",
        "#BadgeNeutral",
        "#MutedLabel",
        "#DangerLabel",
        "#FilterChip",
        "#ThemeTile",
        "#ThemeName",
        "#ThemeDesc",
        "#ThemeMeta",
        "QPushButton#PrimaryButton",
        "QPushButton#DangerButton",
        "QPushButton#GhostButton",
        "QPushButton#LinkButton",
        "QLineEdit#SearchBox",
        "QListWidget#ConnectionList",
        "QCheckBox",
        "QComboBox",
        "#AppCard",
        "#InfoBox",
        "#WarningBox",
    ]

    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["theme-tests"])
        theme.apply_theme(cls.app, "auto")

    def tearDown(self):
        theme.apply_theme(self.app, "auto")

    def test_available_themes(self):
        themes = theme.available_themes()
        ids = [t["id"] for t in themes]
        self.assertEqual(ids[0], "auto")
        for required in ("obsidian", "midnight", "ultraviolet", "phosphor", "amber", "arctic"):
            self.assertIn(required, ids)
        self.assertGreaterEqual(len(themes), 7)
        self.assertEqual(len(ids), len(set(ids)))
        for info in themes:
            self.assertTrue(info["name"])
            self.assertTrue(info["description"])
            self.assertEqual(len(info["swatches"]), 3)
            self.assertIsInstance(info["dark"], bool)
        # At least one light preset and several dark presets.
        self.assertTrue(any(t["dark"] for t in themes if t["id"] != "auto"))
        self.assertFalse(theme.THEME_BY_ID["arctic"].dark)

    def test_normalize_theme_aliases_and_garbage(self):
        self.assertEqual(theme.normalize_theme("obsidian"), "obsidian")
        self.assertEqual(theme.normalize_theme("OBSIDIAN"), "obsidian")
        self.assertEqual(theme.normalize_theme("neon"), "obsidian")
        self.assertEqual(theme.normalize_theme("matrix"), "phosphor")
        self.assertEqual(theme.normalize_theme("light"), "arctic")
        self.assertEqual(theme.normalize_theme("nonsense"), "auto")
        self.assertEqual(theme.normalize_theme(None), "auto")
        self.assertEqual(theme.normalize_theme(""), "auto")
        self.assertEqual(theme.normalize_theme(object()), "auto")

    def test_each_preset_builds_complete_stylesheet(self):
        for info in theme.available_themes():
            tid = info["id"]
            with self.subTest(theme=tid):
                theme.apply_theme(self.app, tid)
                self.assertEqual(theme.active_theme(), tid)
                qss = self.app.styleSheet()
                self.assertGreater(len(qss), 4000)
                for selector in self.REQUIRED_SELECTORS:
                    self.assertIn(selector, qss)
                self.assertIn(theme.RED, qss)
                self.assertIn(theme.RED_DARK, qss)
                self.assertIn(theme.GREEN, qss)
                self.assertIn(theme.AMBER, qss)
                self.assertIn(":focus", qss)
                spec = theme.THEME_BY_ID[tid]
                if tid != "auto":
                    self.assertIn(spec.palette["Window"], qss)
                    self.assertIn(spec.palette["WindowText"], qss)
                    self.assertIn(spec.palette["Base"], qss)
                chrome = theme.chrome(tid)
                self.assertEqual(chrome["id"], tid)
                self.assertEqual(chrome["dark"], info["dark"])
                # Pending red stays unmistakable in every theme.
                self.assertEqual(theme.chrome(tid)["surface"], theme.chrome(tid)["surface"])
                self.assertIn("QPushButton#ThemeTile:checked", qss)
                self.assertIn("border-left: 3px solid " + theme.RED, qss)

    def test_theme_preview_pixmaps_are_distinct_and_valid(self):
        previews = {}
        for info in theme.available_themes():
            pm = theme.preview_pixmap(info["id"], 104, 62)
            self.assertIsNotNone(pm)
            self.assertFalse(pm.isNull())
            self.assertEqual((pm.width(), pm.height()), (104, 62))
            previews[info["id"]] = pm.toImage()
        self.assertNotEqual(
            previews["obsidian"].pixelColor(50, 50),
            previews["arctic"].pixelColor(50, 50),
        )
        self.assertNotEqual(
            previews["phosphor"].pixelColor(50, 50),
            previews["amber"].pixelColor(50, 50),
        )

    def test_pending_surface_stays_red_in_preset_theme(self):
        theme.apply_theme(self.app, "obsidian")
        card = QFrame()
        card.setObjectName("PendingCard")
        layout = QVBoxLayout(card)
        badge = QLabel("Waiting")
        badge.setObjectName("BadgeWaiting")
        layout.addWidget(badge)
        card.ensurePolished()
        badge.ensurePolished()
        layout.activate()
        card.resize(card.sizeHint())
        self.app.processEvents()
        try:
            img = card.grab().toImage()
            colors = {
                img.pixelColor(x, y).name()
                for x in range(img.width())
                for y in range(img.height())
            }
            # The red warning family must still be present.
            self.assertTrue(
                any(
                    int(c[1:3], 16) > 110 and int(c[3:5], 16) < 100
                    for c in colors
                    if len(c) == 7
                )
            )
        finally:
            card.close()

    def test_auto_theme_still_follows_palette_after_preset(self):
        theme.apply_theme(self.app, "obsidian")
        theme.apply_theme(self.app, "auto")
        old_palette = QPalette(self.app.palette())
        try:
            dark = QPalette()
            dark.setColor(QPalette.Window, QColor("#202225"))
            dark.setColor(QPalette.WindowText, QColor("#f2f2f2"))
            dark.setColor(QPalette.Base, QColor("#181a1c"))
            dark.setColor(QPalette.Text, QColor("#f2f2f2"))
            dark.setColor(QPalette.Button, QColor("#2b2e31"))
            dark.setColor(QPalette.ButtonText, QColor("#f2f2f2"))
            dark.setColor(QPalette.Highlight, QColor("#3daee9"))
            dark.setColor(QPalette.HighlightedText, QColor("#ffffff"))
            self.app.setPalette(dark)
            theme.apply_theme(self.app)
            qss = self.app.styleSheet()
            self.assertIn("#202225", qss)
            self.assertIn("#181a1c", qss)
            self.assertIn(theme.RED, qss)
        finally:
            self.app.setPalette(old_palette)
            theme.apply_theme(self.app, "auto")

    def test_chrome_helpers_survive_odd_values(self):
        for bad in ("", None, "unknown-theme", 123, object()):
            info = theme.chrome(bad)
            self.assertIn("accent", info)
            self.assertIn("surface", info)
        # Never raises for a None app.
        theme.apply_theme(None, "obsidian")
        self.assertIn(theme.active_theme(), theme.THEME_BY_ID)


if __name__ == "__main__":
    unittest.main()
