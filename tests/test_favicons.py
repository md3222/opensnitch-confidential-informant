"""Tests for local website favicons / provider badges and app icon lookup."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from PyQt5.QtCore import QBuffer, QByteArray, QIODevice, QSize  # noqa: E402
from PyQt5.QtGui import QColor, QIcon, QImage, QPixmap  # noqa: E402
from PyQt5.QtWidgets import QApplication  # noqa: E402

from gatekeeper.gui import appinfo, favicons, iconfiles, theme  # noqa: E402


def _png_bytes(width: int = 32, color: str = "#e53935") -> bytes:
    image = QImage(width, width, QImage.Format_ARGB32)
    image.fill(QColor(color))
    array = QByteArray()
    buf = QBuffer(array)
    buf.open(QIODevice.WriteOnly)
    image.save(buf, "PNG")
    buf.close()
    return bytes(array)


def _make_firefox_db(base_dir: str, name: str = "profile") -> str:
    profile = os.path.join(base_dir, name)
    os.makedirs(profile, exist_ok=True)
    db_path = os.path.join(profile, "favicons.sqlite")
    con = sqlite3.connect(db_path)
    try:
        con.execute("CREATE TABLE moz_icons (id INTEGER PRIMARY KEY, icon_url TEXT, width INTEGER, data BLOB)")
        con.execute("CREATE TABLE moz_pages_w_icons (id INTEGER PRIMARY KEY, page_url TEXT)")
        con.execute("CREATE TABLE moz_icons_to_pages (page_id INTEGER, icon_id INTEGER)")
        con.execute(
            "INSERT INTO moz_icons (id, icon_url, width, data) VALUES (1, 'https://example.com/favicon.png', 32, ?)",
            (_png_bytes(32, "#e53935"),),
        )
        con.execute("INSERT INTO moz_pages_w_icons (id, page_url) VALUES (1, 'https://www.example.com/page')")
        con.execute("INSERT INTO moz_icons_to_pages (page_id, icon_id) VALUES (1, 1)")
        # A tiny 16px icon for another host should be ignored if a better one exists.
        con.execute(
            "INSERT INTO moz_icons (id, icon_url, width, data) VALUES (2, 'https://sub.example.org/favicon.ico', 16, ?)",
            (_png_bytes(16, "#1e88e5"),),
        )
        con.execute("INSERT INTO moz_pages_w_icons (id, page_url) VALUES (2, 'https://sub.example.org/')")
        con.execute("INSERT INTO moz_icons_to_pages (page_id, icon_id) VALUES (2, 2)")
        con.commit()
    finally:
        con.close()
    return base_dir


def _make_chromium_db(base_dir: str, name: str = "Default") -> str:
    profile = os.path.join(base_dir, name)
    os.makedirs(profile, exist_ok=True)
    db_path = os.path.join(profile, "Favicons")
    con = sqlite3.connect(db_path)
    try:
        con.execute("CREATE TABLE favicons (id INTEGER PRIMARY KEY, icon_type INTEGER, width INTEGER, data BLOB)")
        con.execute("CREATE TABLE icon_mapping (page_url TEXT, icon_id INTEGER)")
        con.execute(
            "INSERT INTO favicons (id, icon_type, width, data) VALUES (1, 1, 32, ?)",
            (_png_bytes(32, "#43a047"),),
        )
        con.execute("INSERT INTO icon_mapping (page_url, icon_id) VALUES ('https://chromed.example.net/', 1)")
        con.commit()
    finally:
        con.close()
    return base_dir


class FaviconTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["favicons-tests"])
        theme.apply_theme(cls.app, "auto")

    def test_library_reads_firefox_and_chromium_local_databases(self):
        with tempfile.TemporaryDirectory() as tmp:
            ff = _make_firefox_db(os.path.join(tmp, "ff"))
            cr = _make_chromium_db(os.path.join(tmp, "cr"))
            lib = favicons.FaviconLibrary(firefox_dirs=[ff], chromium_dirs=[cr])
            self.assertFalse(lib.loaded)
            lib.load_sync()
            self.assertTrue(lib.loaded)
            self.assertIsNotNone(lib.icon_bytes_for_host("example.com"))
            self.assertIsNotNone(lib.icon_bytes_for_host("www.example.com"))
            self.assertIsNotNone(lib.icon_bytes_for_host("sub.example.org"))
            self.assertIsNotNone(lib.icon_bytes_for_host("chromed.example.net"))
            self.assertIsNone(lib.icon_bytes_for_host("missing.invalid"))
            self.assertGreaterEqual(lib.host_count(), 3)

    def test_destination_pixmap_prefers_cached_favicon_and_masks(self):
        with tempfile.TemporaryDirectory() as tmp:
            ff = _make_firefox_db(os.path.join(tmp, "ff"))
            lib = favicons.FaviconLibrary(firefox_dirs=[ff], chromium_dirs=[])
            lib.load_sync()
            real = favicons.destination_pixmap(
                host="example.com", size=28, library=lib
            )
            hidden = favicons.destination_pixmap(
                host="example.com", size=28, mask=True, library=lib
            )
            self.assertFalse(real.isNull())
            self.assertEqual((real.width(), real.height()), (28, 28))
            self.assertFalse(hidden.isNull())
            # The real favicon is red; the hidden badge must not leak its color.
            real_img = real.toImage()
            hidden_img = hidden.toImage()

            def strong_red_count(img) -> int:
                count = 0
                for y in range(img.height()):
                    for x in range(img.width()):
                        c = img.pixelColor(x, y)
                        if c.alpha() > 200 and c.red() > 170 and c.red() > c.green() + 70 and c.red() > c.blue() + 70:
                            count += 1
                return count

            self.assertGreater(strong_red_count(real_img), 100)
            self.assertEqual(strong_red_count(hidden_img), 0)

    def test_provider_matching_and_badges(self):
        self.assertEqual(favicons.provider_for("www.youtube.com").key, "youtube")
        self.assertEqual(favicons.provider_for("github.com").key, "github")
        self.assertEqual(favicons.provider_for("", "Google LLC").key, "google")
        self.assertEqual(
            favicons.provider_for("", "Cloudflare, Inc.", "").key, "cloudflare"
        )
        self.assertEqual(
            favicons.provider_for("", "Akamai Technologies, Inc.", "one.one.one.one").key,
            "akamai",
        )
        self.assertEqual(
            favicons.provider_for("", "Hetzner Online GmbH").key, "hetzner"
        )
        self.assertIsNone(favicons.provider_for("", "Example Corp"))

        hosts = [
            ("google.com", "Google LLC", ""),
            ("github.com", "GitHub, Inc.", ""),
            ("", "Cloudflare, Inc.", ""),
            ("", "Akamai Technologies, Inc.", ""),
            ("", "Hetzner Online GmbH", ""),
            ("example.com", "Example Corp", ""),
            ("", "", ""),
        ]
        for host, owner, ptr in hosts:
            with self.subTest(host=host, owner=owner):
                pm = favicons.destination_pixmap(
                    host=host, owner=owner, ptr_text=ptr, ip="203.0.113.9", size=24
                )
                self.assertFalse(pm.isNull())
                self.assertEqual((pm.width(), pm.height()), (24, 24))

        # Distinct providers should not render identical badges.
        cloudflare = favicons.destination_pixmap(owner="Cloudflare, Inc.", size=24)
        hetzner = favicons.destination_pixmap(owner="Hetzner Online GmbH", size=24)
        self.assertNotEqual(cloudflare.toImage(), hetzner.toImage())

    def test_composite_app_and_destination_badge(self):
        app_icon = appinfo.app_icon("/opt/firefox/firefox-bin", [], 40)
        self.assertFalse(app_icon.isNull())
        view = SimpleNamespace(
            dst_host="example.com",
            remote_host="93.184.216.34",
            destination=SimpleNamespace(
                host="93.184.216.34",
                owner="Example Corp",
                ptr_text="",
            ),
            fields={"dst_host": "example.com", "dst_ip": "93.184.216.34"},
        )
        combined = favicons.app_badge_pixmap(app_icon, view, 40, mask=False)
        hidden = favicons.app_badge_pixmap(app_icon, view, 40, mask=True)
        self.assertFalse(combined.isNull())
        self.assertEqual((combined.width(), combined.height()), (40, 40))
        self.assertFalse(hidden.isNull())
        self.assertNotEqual(combined.toImage(), hidden.toImage())

    def test_lookup_never_blocks_or_raises_without_browser_profiles(self):
        lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[])
        lib.start_background_load()
        self.assertIsNone(lib.icon_bytes_for_host("nothing.invalid"))
        lib.load_sync()  # wait-free and idempotent once loaded
        empty = favicons.destination_pixmap(host="", owner="", ip="", size=18, library=lib)
        self.assertFalse(empty.isNull())


class AppIconLookupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication(["appicon-tests"])

    def tearDown(self):
        iconfiles.clear_cache()

    def test_builtin_github_cli_and_opencode_icons(self):
        gh = appinfo.app_info("/home/someone/.local/bin/gh")
        self.assertEqual(gh.name, "GitHub CLI")
        self.assertEqual(gh.icon_name, "github")
        oc = appinfo.app_info("/home/someone/.opencode/bin/opencode")
        self.assertEqual(oc.name, "OpenCode")
        self.assertTrue(oc.icon_name)
        icon = appinfo.app_icon("/home/someone/.local/bin/gh", [], 32)
        self.assertFalse(icon.isNull())

    def test_icon_file_finder_uses_xdg_icon_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            icon_path = os.path.join(
                tmp, "icons", "UniqueTheme", "64x64", "apps", "gk-unique-icon.png"
            )
            os.makedirs(os.path.dirname(icon_path), exist_ok=True)
            self.assertTrue(
                QPixmap(32, 32).save(icon_path, "PNG")
            )
            old_xdg = os.environ.get("XDG_DATA_HOME")
            os.environ["XDG_DATA_HOME"] = tmp
            iconfiles.clear_cache()
            try:
                found = iconfiles.find_icon_file("gk-unique-icon", 48)
                self.assertEqual(found, icon_path)
                found_small = iconfiles.find_icon_file("gk-unique-icon.png", 16)
                self.assertEqual(found_small, icon_path)
                self.assertIsNone(iconfiles.find_icon_file("gk-no-such-icon-zzz", 48))
                self.assertIsNone(iconfiles.find_icon_file("/no/such/path.png", 48))
                self.assertIsNone(iconfiles.find_icon_file("../evil", 48))
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_DATA_HOME", None)
                else:
                    os.environ["XDG_DATA_HOME"] = old_xdg
                iconfiles.clear_cache()

    def test_desktop_entry_absolute_icon_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            icon_path = os.path.join(tmp, "custom-app.png")
            self.assertTrue(QPixmap(48, 48).save(icon_path, "PNG"))
            app_dir = os.path.join(tmp, "applications")
            os.makedirs(app_dir, exist_ok=True)
            with open(os.path.join(app_dir, "gk-custom.desktop"), "w") as fh:
                fh.write(
                    "[Desktop Entry]\n"
                    "Type=Application\n"
                    "Name=GK Custom Tool\n"
                    f"Exec=/usr/local/bin/gk-custom-tool\n"
                    f"Icon={icon_path}\n"
                )
            # appinfo's desktop index is lazy and cached; point HOME/XDG at the
            # temp tree and patch the cached index for this test.
            import gatekeeper.gui.appinfo as ai
            old_index = ai._INDEX
            old_xdg_home = os.environ.get("XDG_DATA_HOME")
            os.environ["XDG_DATA_HOME"] = tmp
            try:
                ai._INDEX = None
                info = appinfo.app_info("/usr/local/bin/gk-custom-tool")
                self.assertEqual(info.name, "GK Custom Tool")
                self.assertEqual(info.icon_name, icon_path)
                icon = appinfo.app_icon("/usr/local/bin/gk-custom-tool", [], 32)
                self.assertFalse(icon.isNull())
            finally:
                ai._INDEX = old_index
                if old_xdg_home is None:
                    os.environ.pop("XDG_DATA_HOME", None)
                else:
                    os.environ["XDG_DATA_HOME"] = old_xdg_home


if __name__ == "__main__":
    unittest.main()
