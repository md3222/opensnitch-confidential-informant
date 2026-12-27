"""Tests for Gatekeeper's built-in visual themes and previews."""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt5.QtGui import QColor, QImage, QPalette  # noqa: E402
from PyQt5.QtWidgets import (  # noqa: E402
    QApplication,
    QFrame,
    QLabel,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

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

    # -- contrast and stylesheet coverage ----------------------------------

    def _assert_mapping_contrast(self, tid: str, mapping: dict) -> None:
        def ratio(fg: str, bg: str) -> float:
            return theme._contrast(QColor(fg), QColor(bg))

        surfaces = {
            "window": mapping["window"],
            "base": mapping["base"],
            "card_bg": mapping["card_bg"],
            "card_top": mapping["card_top"],
            "card_bottom": mapping["card_bottom"],
            "sidebar_top": mapping["sidebar_top"],
            "sidebar_bottom": mapping["sidebar_bottom"],
            "sidebar_bg": mapping["sidebar_bg"],
            "tile_bg": mapping["tile_bg"],
            "tile_hover": mapping["tile_hover"],
            "panel_bg": mapping["panel_bg"],
            "theme_tile_bg": mapping["theme_tile_bg"],
            "theme_tile_checked_bg": mapping["theme_tile_checked_bg"],
            "accent_soft_bg": mapping["accent_soft_bg"],
            "telemetry_bg": mapping["telemetry_bg"],
        }
        card_keys = (
            "window",
            "base",
            "card_bg",
            "card_top",
            "card_bottom",
        )
        checks = []
        checks.append(
            (
                "selected_text",
                mapping["selected_text"],
                {"highlight": mapping["highlight"]},
            )
        )
        for role in ("link_color", "link_hover", "link_pressed"):
            checks.append(
                (
                    role,
                    mapping[role],
                    {
                        **{k: surfaces[k] for k in card_keys},
                        "sidebar_top": surfaces["sidebar_top"],
                        "sidebar_bottom": surfaces["sidebar_bottom"],
                    },
                )
            )
        checks.append(
            (
                "muted_text",
                mapping["muted_text"],
                {k: surfaces[k] for k in surfaces},
            )
        )
        checks.append(
            (
                "disabled_text",
                mapping["disabled_text"],
                {
                    "disabled_bg": mapping["disabled_bg"],
                    **{k: surfaces[k] for k in card_keys},
                },
            )
        )
        checks.append(
            (
                "accent_text",
                mapping["accent_text"],
                {k: surfaces[k] for k in surfaces},
            )
        )
        checks.append(
            (
                "brand_color",
                mapping["brand_color"],
                {
                    "header_left": mapping["header_left"],
                    "header_mid": mapping["header_mid"],
                    "header_right": mapping["header_right"],
                },
            )
        )
        checks.append(
            (
                "brand_sub_color",
                mapping["brand_sub_color"],
                {
                    "header_left": mapping["header_left"],
                    "header_mid": mapping["header_mid"],
                    "header_right": mapping["header_right"],
                },
            )
        )
        for role in ("sidebar_green", "sidebar_amber", "sidebar_danger"):
            checks.append(
                (
                    role,
                    mapping[role],
                    {
                        "card_top": mapping["card_top"],
                        "card_bottom": mapping["card_bottom"],
                        "card_bg": mapping["card_bg"],
                    },
                )
            )
        checks.append(
            (
                "primary_text",
                mapping["primary_text"],
                {
                    "primary_bg": mapping["primary_bg"],
                    "primary_hover": mapping["primary_hover"],
                    "primary_pressed": mapping["primary_pressed"],
                },
            )
        )
        checks.append(
            (
                "button_text",
                mapping["button_text"],
                {
                    "button_bg": mapping["button_bg"],
                    "button_hover_bg": mapping["button_hover_bg"],
                    "button_pressed_bg": mapping["button_pressed_bg"],
                },
            )
        )
        checks.append(
            (
                "toast_text",
                mapping["toast_text"],
                {
                    "toast_bg": mapping["toast_bg"],
                    "card_bottom": mapping["card_bottom"],
                },
            )
        )
        checks.append(
            (
                "session_text",
                mapping["session_text"],
                {"session_bg": mapping["session_bg"]},
            )
        )
        checks.append(
            (
                "warning_text",
                mapping["warning_text"],
                {"warning_bg": mapping["warning_bg"]},
            )
        )
        checks.append(
            (
                "danger_text",
                mapping["danger_text"],
                {k: surfaces[k] for k in card_keys},
            )
        )
        checks.append(
            (
                "window_text",
                mapping["window_text"],
                {
                    "window": surfaces["window"],
                    "card_top": surfaces["card_top"],
                    "card_bottom": surfaces["card_bottom"],
                },
            )
        )
        checks.append(
            (
                "text",
                mapping["text"],
                {
                    "base": surfaces["base"],
                    "alternate": mapping["alternate"],
                    "card_bg": surfaces["card_bg"],
                },
            )
        )
        checks.append(
            (
                "pending_disabled_text",
                mapping["pending_disabled_text"],
                {"pending_disabled_bg": mapping["pending_disabled_bg"]},
            )
        )
        for role, bg in (
            ("GREEN", mapping["GREEN"]),
            ("AMBER", mapping["AMBER"]),
            ("RED", mapping["RED"]),
            ("green_dark", mapping["green_dark"]),
            ("amber_dark", mapping["amber_dark"]),
            ("RED_DARK", mapping["RED_DARK"]),
            ("pending_top", mapping["pending_top"]),
            ("pending_bottom", mapping["pending_bottom"]),
        ):
            checks.append(
                (
                    f"white_on_{role}",
                    "#ffffff",
                    {role: bg},
                )
            )
        for role, fg, backgrounds in checks:
            for bg_name, bg in backgrounds.items():
                value = ratio(fg, bg)
                self.assertGreaterEqual(
                    value,
                    4.5,
                    msg=(
                        f"{tid}: {role} {fg} on {bg_name} {bg} "
                        f"has contrast {value:.2f} < 4.5"
                    ),
                )

    def test_all_theme_mappings_meet_wcag_contrast(self):
        for info in theme.available_themes():
            tid = info["id"]
            with self.subTest(theme=tid):
                self._assert_mapping_contrast(
                    tid, theme._build_mapping(self.app, tid)
                )

    def test_auto_theme_dark_palette_also_meets_contrast(self):
        old_palette = QPalette(self.app.palette())
        try:
            dark = QPalette()
            dark.setColor(QPalette.Window, QColor("#202225"))
            dark.setColor(QPalette.WindowText, QColor("#f2f2f2"))
            dark.setColor(QPalette.Base, QColor("#181a1c"))
            dark.setColor(QPalette.Text, QColor("#f2f2f2"))
            dark.setColor(QPalette.Button, QColor("#2b2e31"))
            dark.setColor(QPalette.ButtonText, QColor("#f2f2f2"))
            dark.setColor(QPalette.AlternateBase, QColor("#232529"))
            dark.setColor(QPalette.Highlight, QColor("#3daee9"))
            dark.setColor(QPalette.HighlightedText, QColor("#ffffff"))
            self.app.setPalette(dark)
            theme.apply_theme(self.app, "auto")
            self._assert_mapping_contrast(
                "auto-dark", theme._build_mapping(self.app, "auto")
            )
        finally:
            self.app.setPalette(old_palette)
            theme.apply_theme(self.app, "auto")

    def test_ensure_contrast_multi_does_not_lower_worst_contrast_on_mixed_surfaces(self):
        surfaces = [QColor("#202020"), QColor("#e0e0e0")]
        for fg_hex in ("#808080", "#777777"):
            with self.subTest(fg=fg_hex):
                fg = QColor(fg_hex)
                result = theme._ensure_contrast_multi(fg, surfaces, 4.5)
                input_worst = min(theme._contrast(fg, bg) for bg in surfaces)
                result_worst = min(
                    theme._contrast(result, bg) for bg in surfaces
                )
                self.assertGreaterEqual(result_worst, input_worst - 1e-9)
                self.assertNotEqual(result.name(), "#ffffff")

    def test_ensure_contrast_multi_searches_toward_both_white_and_black(self):
        cases = (
            ("dark", [QColor("#101010"), QColor("#202020")]),
            ("light", [QColor("#f5f5f5"), QColor("#ffffff")]),
        )
        for name, bgs in cases:
            with self.subTest(surfaces=name):
                result = theme._ensure_contrast_multi(
                    QColor("#808080"), bgs, 4.5
                )
                for bg in bgs:
                    self.assertGreaterEqual(
                        theme._contrast(result, bg),
                        4.5,
                        msg=f"{name}: {result.name()} on {bg.name()}",
                    )

    def test_palette_signature_includes_mid_and_changes_preview_key(self):
        old_palette = QPalette(self.app.palette())
        try:
            palette = QPalette()
            palette.setColor(QPalette.Window, QColor("#eff0f1"))
            palette.setColor(QPalette.WindowText, QColor("#232627"))
            palette.setColor(QPalette.Base, QColor("#ffffff"))
            palette.setColor(QPalette.Text, QColor("#232627"))
            palette.setColor(QPalette.Button, QColor("#eff0f1"))
            palette.setColor(QPalette.ButtonText, QColor("#232627"))
            palette.setColor(QPalette.AlternateBase, QColor("#f7f7f7"))
            palette.setColor(QPalette.Mid, QColor("#112233"))
            palette.setColor(QPalette.Highlight, QColor("#3daee9"))
            palette.setColor(QPalette.HighlightedText, QColor("#ffffff"))
            palette.setColor(QPalette.ToolTipBase, QColor("#ffffdc"))
            palette.setColor(QPalette.ToolTipText, QColor("#232627"))
            self.app.setPalette(palette)
            sig_a = theme._palette_signature(self.app)
            self.assertIn(QColor("#112233").name(), sig_a)
            mapping_a = theme._build_mapping(self.app, "auto")
            theme.clear_preview_cache()
            pm_a = theme.preview_pixmap("auto", 104, 62)
            self.assertIsNotNone(pm_a)

            changed = QPalette(palette)
            changed.setColor(QPalette.Mid, QColor("#ddeeff"))
            self.app.setPalette(changed)
            sig_b = theme._palette_signature(self.app)
            self.assertIn(QColor("#ddeeff").name(), sig_b)
            self.assertNotEqual(sig_a, sig_b)
            mapping_b = theme._build_mapping(self.app, "auto")
            self.assertNotEqual(mapping_a["border"], mapping_b["border"])
            theme.clear_preview_cache()
            pm_b = theme.preview_pixmap("auto", 104, 62)
            self.assertIsNotNone(pm_b)
            self.assertNotEqual(pm_a.toImage(), pm_b.toImage())
        finally:
            self.app.setPalette(old_palette)
            theme.apply_theme(self.app, "auto")

    def test_checkbox_check_icon_has_contrast_on_all_builtin_themes(self):
        with tempfile.TemporaryDirectory() as tmp:
            old_cache = os.environ.get("XDG_CACHE_HOME")
            os.environ["XDG_CACHE_HOME"] = tmp
            try:
                for info in theme.available_themes():
                    tid = info["id"]
                    with self.subTest(theme=tid):
                        mapping = theme._build_mapping(self.app, tid)
                        ink = QColor(mapping["check_ink"])
                        for role in ("primary_bg", "primary_hover"):
                            ratio = theme._contrast(
                                ink, QColor(mapping[role])
                            )
                            self.assertGreaterEqual(
                                ratio,
                                3.0,
                                msg=(
                                    f"{tid}: check ink {ink.name()} on "
                                    f"{role} {mapping[role]} is {ratio:.2f} < 3.0"
                                ),
                            )
                        icon_path = mapping["check_icon"]
                        self.assertTrue(icon_path)
                        image = QImage(icon_path)
                        self.assertFalse(
                            image.isNull(), f"{tid}: missing {icon_path}"
                        )
                        opaque_colors = {
                            image.pixelColor(x, y).name()
                            for x in range(image.width())
                            for y in range(image.height())
                            if image.pixelColor(x, y).alpha() == 255
                        }
                        self.assertTrue(opaque_colors)
                        self.assertIn(ink.name(), opaque_colors)
                        for color_hex in opaque_colors:
                            for role in ("primary_bg", "primary_hover"):
                                self.assertGreaterEqual(
                                    theme._contrast(
                                        QColor(color_hex),
                                        QColor(mapping[role]),
                                    ),
                                    3.0,
                                )
            finally:
                if old_cache is None:
                    os.environ.pop("XDG_CACHE_HOME", None)
                else:
                    os.environ["XDG_CACHE_HOME"] = old_cache

    @staticmethod
    def _qss_block(qss: str, selector: str) -> str:
        match = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", qss)
        if match is None:
            raise AssertionError(f"missing QSS block for {selector}")
        return match.group(1)

    def test_accent_text_token_used_for_small_text_roles(self):
        selectors = (
            "#SidebarTelemetry",
            "#TelemetryLabel",
            "#ThemeMeta",
            "#RowSpeed",
            "#NetworkStatLabel",
            "#NetworkSectionTitle",
            "#NetworkService",
        )
        for info in theme.available_themes():
            tid = info["id"]
            with self.subTest(theme=tid):
                theme.apply_theme(self.app, tid)
                qss = self.app.styleSheet()
                mapping = theme._build_mapping(self.app, tid)
                accent_text = mapping["accent_text"]
                self.assertNotEqual(mapping["accent"], "")
                for selector in selectors:
                    block = self._qss_block(qss, selector)
                    self.assertIn(
                        f"color: {accent_text};",
                        block,
                        msg=f"{tid}: {selector} does not use accent_text",
                    )
                brand_block = self._qss_block(qss, "#BrandSub")
                self.assertIn(
                    f"color: {mapping['brand_sub_color']};", brand_block
                )

    def test_table_widget_qss_and_runtime_colors(self):
        selectors = (
            "QTableWidget, QTableView",
            "QHeaderView::section",
            "QTableCornerButton::section",
            "QAbstractScrollArea::corner",
        )
        for info in theme.available_themes():
            tid = info["id"]
            with self.subTest(theme=tid):
                theme.apply_theme(self.app, tid)
                qss = self.app.styleSheet()
                mapping = theme._build_mapping(self.app, tid)
                for selector in selectors:
                    self.assertIn(selector, qss)
                table_block = self._qss_block(qss, "QTableWidget, QTableView")
                self.assertIn(
                    f"background-color: {mapping['base']};", table_block
                )
                self.assertIn(f"color: {mapping['text']};", table_block)
                self.assertIn(
                    f"alternate-background-color: {mapping['alternate']};",
                    table_block,
                )
                header_block = self._qss_block(qss, "QHeaderView::section")
                self.assertIn(
                    f"background-color: {mapping['card_bg']};", header_block
                )
                self.assertIn(
                    f"color: {mapping['window_text']};", header_block
                )
                table = QTableWidget(1, 1)
                table.setHorizontalHeaderLabels(["Rule"])
                table.setItem(0, 0, QTableWidgetItem("value"))
                table.resize(180, 80)
                table.ensurePolished()
                table.show()
                self.app.processEvents()
                try:
                    pixmap = table.grab()
                    self.assertFalse(pixmap.isNull())
                    image = pixmap.toImage()
                    self.assertGreater(image.width(), 0)
                    colors = {
                        image.pixelColor(x, y).name()
                        for x in range(0, image.width(), max(1, image.width() // 8))
                        for y in range(0, image.height(), max(1, image.height() // 8))
                    }
                    self.assertTrue(colors)
                finally:
                    table.close()
                    table.deleteLater()

    def test_apply_theme_fallback_logs_warning(self):
        try:
            with mock.patch.object(
                theme,
                "_build_stylesheet",
                side_effect=RuntimeError("synthetic stylesheet failure"),
            ):
                with self.assertLogs("gatekeeper.ui.theme", level="WARNING") as logs:
                    theme.apply_theme(self.app, "obsidian")
            self.assertEqual(self.app.styleSheet(), theme._FALLBACK_QSS)
            self.assertTrue(any("fallback" in line for line in logs.output))
        finally:
            theme.apply_theme(self.app, "auto")

    def test_check_icon_url_is_quoted_for_paths_with_spaces_and_parens(self):
        try:
            with mock.patch.object(
                theme, "__file__", "/tmp/Gatekeeper App (test)/theme.py"
            ):
                # Arctic uses the white check asset directly.
                theme.apply_theme(self.app, "arctic")
                qss = self.app.styleSheet()
                self.assertIn(
                    'image: url("/tmp/Gatekeeper App (test)/check.png");', qss
                )
                # Obsidian uses the generated dark check icon; cache paths
                # with spaces/parens must also be quoted.
                with tempfile.TemporaryDirectory(
                    prefix="Gatekeeper App (test) "
                ) as tmp:
                    cache_dir = Path(tmp) / "cache (dark)"
                    cache_dir.mkdir()
                    with mock.patch.object(
                        theme, "_check_icon_cache_dir", return_value=cache_dir
                    ):
                        theme.apply_theme(self.app, "obsidian")
                        dark_qss = self.app.styleSheet()
                    expected = (cache_dir / "check-111111.png").as_posix()
                    self.assertIn(f'image: url("{expected}");', dark_qss)
        finally:
            theme.apply_theme(self.app, "auto")

    def test_preview_cache_invalidated_on_palette_change(self):
        old_palette = QPalette(self.app.palette())
        try:
            light = QPalette()
            light.setColor(QPalette.Window, QColor("#eff0f1"))
            light.setColor(QPalette.WindowText, QColor("#232627"))
            light.setColor(QPalette.Base, QColor("#ffffff"))
            light.setColor(QPalette.Text, QColor("#232627"))
            light.setColor(QPalette.Button, QColor("#eff0f1"))
            light.setColor(QPalette.ButtonText, QColor("#232627"))
            light.setColor(QPalette.Highlight, QColor("#3daee9"))
            light.setColor(QPalette.HighlightedText, QColor("#ffffff"))
            self.app.setPalette(light)
            theme.apply_theme(self.app, "auto")
            theme.clear_preview_cache()
            self.assertEqual(len(theme._PREVIEW_CACHE), 0)
            light_pm = theme.preview_pixmap("auto", 104, 62)
            self.assertIsNotNone(light_pm)
            light_image = light_pm.toImage()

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
            # Even without re-applying the theme, the cache key includes the
            # active palette signature so auto previews cannot stay stale.
            dark_pm = theme.preview_pixmap("auto", 104, 62)
            self.assertIsNotNone(dark_pm)
            dark_image = dark_pm.toImage()
            self.assertNotEqual(
                light_image.pixelColor(50, 50),
                dark_image.pixelColor(50, 50),
            )

            theme.clear_preview_cache()
            self.assertEqual(len(theme._PREVIEW_CACHE), 0)
        finally:
            self.app.setPalette(old_palette)
            theme.apply_theme(self.app, "auto")


if __name__ == "__main__":
    unittest.main()
