"""Tests for Gatekeeper GUI support modules (appinfo, icons, theme).

Run with:
    QT_QPA_PLATFORM=offscreen python3 -m unittest tests.test_gui_support -v
"""

from __future__ import annotations

import os
import stat
import sys
import subprocess
import threading
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt5.QtCore import QSize  # noqa: E402
from PyQt5.QtGui import QColor, QPalette  # noqa: E402
from PyQt5.QtWidgets import (  # noqa: E402
    QApplication,
    QFrame,
    QLabel,
    QVBoxLayout,
)

from gatekeeper.gui import appinfo, icons, theme  # noqa: E402


def _is_red(c: QColor) -> bool:
    return c.alpha() > 0 and c.red() > 150 and c.green() < 95 and c.blue() < 95


def _is_white(c: QColor) -> bool:
    return c.alpha() > 0 and c.red() > 220 and c.green() > 220 and c.blue() > 220


def _is_green(c: QColor) -> bool:
    return c.alpha() > 0 and c.green() > 90 and c.green() > c.red() + 30 and c.green() > c.blue() + 30


def _is_gray(c: QColor) -> bool:
    return c.alpha() > 0 and max(c.red(), c.green(), c.blue()) - min(c.red(), c.green(), c.blue()) <= 2


def _is_colored(c: QColor) -> bool:
    return c.alpha() > 0 and max(c.red(), c.green(), c.blue()) - min(c.red(), c.green(), c.blue()) > 25


def _count_pixels(image, predicate) -> int:
    count = 0
    for y in range(image.height()):
        for x in range(image.width()):
            if predicate(QColor(image.pixel(x, y))):
                count += 1
    return count


class GuiSupportTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["gatekeeper-tests"])


class AppInfoTests(GuiSupportTestCase):
    def test_firefox_known_paths(self):
        for path in ("/usr/bin/firefox", "/opt/firefox/firefox-bin"):
            with self.subTest(path=path):
                info = appinfo.app_info(path)
                self.assertIsInstance(info, appinfo.AppInfo)
                self.assertEqual(info.name, "Firefox")
                self.assertEqual(info.path, path)
                self.assertTrue(info.icon_name)
                self.assertTrue(info.description)

    def test_unknown_path_fallback(self):
        path = "/usr/local/bin/mystery-widget_runner"
        info = appinfo.app_info(path)
        self.assertEqual(info.name, "Mystery Widget Runner")
        self.assertEqual(info.icon_name, "application-x-executable")
        self.assertEqual(info.path, path)
        self.assertEqual(info.description, "")

    def test_empty_path_uses_process_args(self):
        info = appinfo.app_info("", ["/opt/firefox/firefox-bin", "--new-window"])
        self.assertEqual(info.name, "Firefox")
        self.assertEqual(info.path, "/opt/firefox/firefox-bin")

    def test_builtin_fallbacks_and_never_raises(self):
        self.assertEqual(appinfo.app_info("/usr/lib/x86_64-linux-gnu/libexec/kdeconnectd").name, "KDE Connect")
        self.assertEqual(appinfo.app_info("/usr/sbin/avahi-daemon").name, "Avahi")
        # Empty/odd inputs must not raise.
        empty_info = appinfo.app_info("")
        self.assertTrue(empty_info.name)
        self.assertEqual(empty_info.icon_name, "application-x-executable")
        weird = appinfo.app_info(None, None)  # type: ignore[arg-type]
        self.assertTrue(weird.name)

    def test_thread_safe_lazy_lookup(self):
        errors = []

        def worker(i: int) -> None:
            try:
                info = appinfo.app_info(f"/opt/unknown-tool-{i}")
                self.assertIn("Unknown Tool", info.name)
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])

    def test_app_icon_non_null(self):
        for path in ("/usr/local/bin/mystery-widget_runner", "/opt/firefox/firefox-bin"):
            with self.subTest(path=path):
                icon = appinfo.app_icon(path, size=48)
                self.assertFalse(icon.isNull())
                pixmap = icon.pixmap(48, 48)
                self.assertFalse(pixmap.isNull())
                self.assertGreater(pixmap.width(), 0)


class IconTests(GuiSupportTestCase):
    def test_tray_icon_sizes(self):
        icon = icons.tray_icon()
        self.assertFalse(icon.isNull())
        available = {(s.width(), s.height()) for s in icon.availableSizes()}
        for size in (16, 22, 24, 32, 48, 64):
            self.assertIn((size, size), available)
            pixmap = icon.pixmap(QSize(size, size))
            self.assertFalse(pixmap.isNull())
            self.assertEqual((pixmap.width(), pixmap.height()), (size, size))

    def test_tray_icon_states_and_pending_overlay(self):
        protected_img = icons.tray_icon(0, True).pixmap(48, 48).toImage()
        off_img = icons.tray_icon(0, False).pixmap(48, 48).toImage()
        pending_img = icons.tray_icon(3, True).pixmap(48, 48).toImage()
        pending_small = icons.tray_icon(1, False).pixmap(24, 24).toImage()

        for img in (protected_img, off_img, pending_img, pending_small):
            self.assertGreater(_count_pixels(img, lambda c: c.alpha() > 0), 20)

        protected_red = _count_pixels(protected_img, _is_red)
        off_red = _count_pixels(off_img, _is_red)
        pending_red = _count_pixels(pending_img, _is_red)
        small_red = _count_pixels(pending_small, _is_red)

        self.assertEqual(protected_red, 0)
        self.assertEqual(off_red, 0)
        self.assertGreater(pending_red, 100)
        self.assertGreater(small_red, 10)

    def test_exclamation_pixmap(self):
        pm = icons.exclamation_pixmap(28)
        self.assertFalse(pm.isNull())
        self.assertEqual((pm.width(), pm.height()), (28, 28))
        img = pm.toImage()
        self.assertGreater(_count_pixels(img, _is_red), 100)
        self.assertGreater(_count_pixels(img, _is_white), 5)
        self.assertEqual(img.pixelColor(0, 0).alpha(), 0)

        counted = icons.exclamation_pixmap(40, count=12)
        self.assertFalse(counted.isNull())
        self.assertEqual((counted.width(), counted.height()), (40, 40))
        cimg = counted.toImage()
        self.assertGreater(_count_pixels(cimg, _is_red), 100)
        self.assertGreater(_count_pixels(cimg, _is_white), 5)

    def test_status_dot_and_icon(self):
        pm = icons.status_dot_pixmap("#2e7d32", 12)
        self.assertFalse(pm.isNull())
        self.assertEqual((pm.width(), pm.height()), (12, 12))
        img = pm.toImage()
        self.assertGreater(_count_pixels(img, _is_green), 10)
        self.assertEqual(img.pixelColor(0, 0).alpha(), 0)

        invalid = icons.status_dot_pixmap("not-a-real-color", 10)
        self.assertFalse(invalid.isNull())

        icon = icons.status_icon("red", 12)
        self.assertFalse(icon.isNull())
        self.assertFalse(icon.pixmap(12, 12).isNull())

    def test_shield_pixmap_states(self):
        protected = icons.shield_pixmap("protected", 48)
        off = icons.shield_pixmap("off", 48)
        waiting = icons.shield_pixmap("waiting", 48)
        for pm in (protected, off, waiting):
            self.assertFalse(pm.isNull())
            self.assertEqual((pm.width(), pm.height()), (48, 48))

        pimg = protected.toImage()
        oimg = off.toImage()
        wimg = waiting.toImage()
        self.assertGreater(_count_pixels(pimg, _is_colored), 200)
        self.assertGreater(_count_pixels(oimg, _is_gray), 200)
        self.assertEqual(_count_pixels(oimg, _is_colored), 0)
        self.assertGreater(_count_pixels(wimg, _is_colored), 200)
        self.assertFalse(icons.shield_pixmap("something-else", 32).isNull())

    def test_app_letter_icon(self):
        icon = icons.app_letter_icon("firefox", 48)
        self.assertFalse(icon.isNull())
        sizes = {(s.width(), s.height()) for s in icon.availableSizes()}
        self.assertIn((48, 48), sizes)
        pm = icon.pixmap(48, 48)
        self.assertFalse(pm.isNull())
        img = pm.toImage()
        self.assertGreater(_count_pixels(img, lambda c: c.alpha() > 0), 1000)
        self.assertEqual(img.pixelColor(0, 0).alpha(), 0)

        same = icons.app_letter_icon("firefox", 48).pixmap(48, 48).toImage()
        self.assertEqual(
            img.pixelColor(10, 24).name(),
            same.pixelColor(10, 24).name(),
        )
        custom = icons.app_letter_icon("z", 32, QColor("#336699"))
        self.assertFalse(custom.isNull())
        self.assertFalse(custom.pixmap(32, 32).isNull())
        blank = icons.app_letter_icon("", 24)
        self.assertFalse(blank.isNull())

    def test_notification_icon_path(self):
        import tempfile
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"XDG_CACHE_HOME": tmp}):
                path = icons.notification_icon_path()
                self.assertIsInstance(path, str)
                assert path is not None
                self.assertTrue(os.path.isfile(path))
                expected = os.path.join(tmp, "gatekeeper", "gatekeeper-icon.png")
                self.assertEqual(os.path.realpath(path), os.path.realpath(expected))
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
                self.assertEqual(
                    stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700
                )
                with open(path, "rb") as fh:
                    self.assertEqual(fh.read(8), b"\x89PNG\r\n\x1a\n")
                self.assertEqual(icons.notification_icon_path(), path)

    def test_no_gui_app_guards(self):
        code = (
            "import sys\n"
            f"sys.path.insert(0, {_ROOT!r})\n"
            "from gatekeeper.gui import icons\n"
            "assert icons.notification_icon_path() is None\n"
            "assert icons.tray_icon().isNull()\n"
            "assert icons.exclamation_pixmap() is None\n"
            "assert icons.shield_pixmap() is None\n"
            "assert icons.status_dot_pixmap('red') is None\n"
            "assert icons.status_icon('red').isNull()\n"
            "assert icons.app_letter_icon('A').isNull()\n"
            "print('ok')\n"
        )
        env = dict(os.environ)
        env["QT_QPA_PLATFORM"] = "offscreen"
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ok", result.stdout)


class ThemeTests(GuiSupportTestCase):
    REQUIRED_SELECTORS = [
        "#Header",
        "#Sidebar",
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
        "QPushButton#PrimaryButton",
        "QPushButton#DangerButton",
        "QPushButton#GhostButton",
        "QPushButton#LinkButton",
        "QLineEdit#SearchBox",
        "QListWidget#ConnectionList",
        "QListWidget#PermissionList",
        "QCheckBox",
        "QComboBox",
        "QToolButton",
        "#AppCard",
        "#ExpandButton",
        "#InfoBox",
        "#WarningBox",
    ]

    def tearDown(self):
        self.app.setPalette(QPalette(self.app.style().standardPalette()))
        theme.apply_theme(self.app)

    def test_constants(self):
        self.assertEqual(theme.RED, "#c62828")
        self.assertEqual(theme.RED_DARK, "#8e0000")
        self.assertEqual(theme.GREEN, "#2e7d32")
        self.assertEqual(theme.AMBER, "#8d6e00")

    def test_apply_theme_light(self):
        old_style = self.app.styleSheet()
        try:
            theme.apply_theme(self.app)
            qss = self.app.styleSheet()
            self.assertTrue(qss.strip())
            for selector in self.REQUIRED_SELECTORS:
                with self.subTest(selector=selector):
                    self.assertIn(selector, qss)
            self.assertIn(theme.RED, qss)
            self.assertIn("#c62828", qss)
            self.assertIn(":focus", qss)
            self.assertIn("2px solid", qss)
            window_hex = QColor(self.app.palette().color(QPalette.Window)).name()
            self.assertIn(window_hex, qss)
            self.assertGreater(len(qss), 2000)
        finally:
            self.app.setStyleSheet(old_style)

    def test_apply_theme_follows_dark_palette(self):
        old_palette = QPalette(self.app.palette())
        old_style = self.app.styleSheet()
        try:
            dark = QPalette()
            dark.setColor(QPalette.Window, QColor("#202225"))
            dark.setColor(QPalette.WindowText, QColor("#f2f2f2"))
            dark.setColor(QPalette.Base, QColor("#181a1c"))
            dark.setColor(QPalette.Text, QColor("#f2f2f2"))
            dark.setColor(QPalette.Button, QColor("#2b2e31"))
            dark.setColor(QPalette.ButtonText, QColor("#f2f2f2"))
            dark.setColor(QPalette.AlternateBase, QColor("#222528"))
            dark.setColor(QPalette.Mid, QColor("#55595c"))
            dark.setColor(QPalette.Highlight, QColor("#3daee9"))
            dark.setColor(QPalette.HighlightedText, QColor("#ffffff"))
            dark.setColor(QPalette.ToolTipBase, QColor("#2b2e31"))
            dark.setColor(QPalette.ToolTipText, QColor("#f2f2f2"))
            self.app.setPalette(dark)

            theme.apply_theme(self.app)
            qss = self.app.styleSheet()
            self.assertIn("#202225", qss)
            self.assertIn("#f2f2f2", qss)
            self.assertIn("#181a1c", qss)
            self.assertIn(theme.RED, qss)
            self.assertIn(theme.AMBER, qss)
            for selector in self.REQUIRED_SELECTORS:
                self.assertIn(selector, qss)
        finally:
            self.app.setPalette(old_palette)
            self.app.setStyleSheet(old_style)

    def test_badge_background_visible_inside_card(self):
        theme.apply_theme(self.app)
        card = QFrame()
        card.setObjectName("Card")
        layout = QVBoxLayout(card)
        badge = QLabel("Allowed")
        badge.setObjectName("BadgeAllowed")
        layout.addWidget(badge)
        card.ensurePolished()
        badge.ensurePolished()
        layout.activate()
        card.resize(card.sizeHint())
        self.app.processEvents()
        try:
            img = badge.grab().toImage()
            colors = {
                img.pixelColor(x, y).name()
                for x in range(img.width())
                for y in range(img.height())
            }
            self.assertIn("#2e7d32", colors)
            self.assertIn("#ffffff", colors)
        finally:
            card.close()

    def test_weird_palette_and_none_do_not_raise(self):
        old_palette = QPalette(self.app.palette())
        try:
            weird = QPalette()
            weird.setColor(QPalette.Window, QColor(0, 0, 0, 0))
            weird.setColor(QPalette.WindowText, QColor(0, 0, 0, 0))
            weird.setColor(QPalette.Base, QColor(0, 0, 0, 0))
            weird.setColor(QPalette.Text, QColor(0, 0, 0, 0))
            weird.setColor(QPalette.Highlight, QColor(0, 0, 0, 0))
            weird.setColor(QPalette.HighlightedText, QColor(0, 0, 0, 0))
            self.app.setPalette(weird)
            theme.apply_theme(self.app)
            self.assertTrue(self.app.styleSheet().strip())
        finally:
            self.app.setPalette(old_palette)
        theme.apply_theme(None)  # type: ignore[arg-type]
        theme.apply_theme(self.app)
        self.assertTrue(self.app.styleSheet().strip())


if __name__ == "__main__":
    unittest.main()
