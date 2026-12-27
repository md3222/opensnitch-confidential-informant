"""Tests for local website favicons / provider badges and app icon lookup."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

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


def _make_modern_chromium_db(base_dir: str, name: str = "Default") -> str:
    """Create a modern Chromium DB using favicon_bitmaps.image_data."""
    profile = os.path.join(base_dir, name)
    os.makedirs(profile, exist_ok=True)
    db_path = os.path.join(profile, "Favicons")
    con = sqlite3.connect(db_path)
    try:
        con.execute("CREATE TABLE favicons (id INTEGER PRIMARY KEY, icon_type INTEGER)")
        con.execute(
            "CREATE TABLE favicon_bitmaps ("
            "id INTEGER PRIMARY KEY, icon_id INTEGER, width INTEGER, "
            "height INTEGER, image_data BLOB)"
        )
        con.execute("CREATE TABLE icon_mapping (page_url TEXT, icon_id INTEGER)")
        con.execute("INSERT INTO favicons (id, icon_type) VALUES (1, 1)")
        con.execute(
            "INSERT INTO favicon_bitmaps (id, icon_id, width, height, image_data) "
            "VALUES (1, 1, 32, 32, ?)",
            (_png_bytes(32, "#1e88e5"),),
        )
        con.execute(
            "INSERT INTO icon_mapping (page_url, icon_id) "
            "VALUES ('https://modern.example.net/', 1)"
        )
        con.commit()
    finally:
        con.close()
    return base_dir


def _make_modern_chromium_db_without_size(
    base_dir: str, name: str = "Default"
) -> str:
    """Modern Chromium DB whose favicon_bitmaps table has no width/height."""
    profile = os.path.join(base_dir, name)
    os.makedirs(profile, exist_ok=True)
    db_path = os.path.join(profile, "Favicons")
    con = sqlite3.connect(db_path)
    try:
        con.execute("CREATE TABLE favicons (id INTEGER PRIMARY KEY, icon_type INTEGER)")
        con.execute(
            "CREATE TABLE favicon_bitmaps ("
            "id INTEGER PRIMARY KEY, icon_id INTEGER, image_data BLOB)"
        )
        con.execute("CREATE TABLE icon_mapping (page_url TEXT, icon_id INTEGER)")
        con.execute("INSERT INTO favicons (id, icon_type) VALUES (1, 1)")
        con.execute(
            "INSERT INTO favicon_bitmaps (id, icon_id, image_data) VALUES (1, 1, ?)",
            (_png_bytes(32, "#8e24aa"),),
        )
        con.execute(
            "INSERT INTO icon_mapping (page_url, icon_id) "
            "VALUES ('https://modern-nosize.example.net/', 1)"
        )
        con.commit()
    finally:
        con.close()
    return base_dir


def _make_legacy_chromium_db_without_size(
    base_dir: str, name: str = "Default"
) -> str:
    """Legacy Chromium DB whose favicons table has no width/height."""
    profile = os.path.join(base_dir, name)
    os.makedirs(profile, exist_ok=True)
    db_path = os.path.join(profile, "Favicons")
    con = sqlite3.connect(db_path)
    try:
        con.execute(
            "CREATE TABLE favicons ("
            "id INTEGER PRIMARY KEY, icon_type INTEGER, data BLOB)"
        )
        con.execute("CREATE TABLE icon_mapping (page_url TEXT, icon_id INTEGER)")
        con.execute(
            "INSERT INTO favicons (id, icon_type, data) VALUES (1, 1, ?)",
            (_png_bytes(32, "#fb8c00"),),
        )
        con.execute(
            "INSERT INTO icon_mapping (page_url, icon_id) "
            "VALUES ('https://legacy-nosize.example.net/', 1)"
        )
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

    def test_library_reads_modern_chromium_favicon_bitmaps_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            cr = _make_modern_chromium_db(os.path.join(tmp, "cr-modern"))
            lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[cr])
            lib.load_sync()
            self.assertTrue(lib.loaded)
            blob = lib.icon_bytes_for_host("modern.example.net")
            self.assertIsNotNone(blob)
            image = QImage()
            self.assertTrue(image.loadFromData(blob))
            self.assertEqual(image.pixelColor(16, 16).name(), "#1e88e5")
            self.assertIsNone(lib.icon_bytes_for_host("missing.invalid"))

    def test_library_reads_modern_chromium_without_width_height_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            cr = _make_modern_chromium_db_without_size(
                os.path.join(tmp, "cr-modern-nosize")
            )
            lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[cr])
            lib.load_sync()
            self.assertTrue(lib.loaded)
            blob = lib.icon_bytes_for_host("modern-nosize.example.net")
            self.assertIsNotNone(blob)
            image = QImage()
            self.assertTrue(image.loadFromData(blob))
            self.assertEqual(image.pixelColor(16, 16).name(), "#8e24aa")

    def test_library_reads_legacy_chromium_without_width_height_columns(self):
        with tempfile.TemporaryDirectory() as tmp:
            cr = _make_legacy_chromium_db_without_size(
                os.path.join(tmp, "cr-legacy-nosize")
            )
            lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[cr])
            lib.load_sync()
            self.assertTrue(lib.loaded)
            blob = lib.icon_bytes_for_host("legacy-nosize.example.net")
            self.assertIsNotNone(blob)
            image = QImage()
            self.assertTrue(image.loadFromData(blob))
            self.assertEqual(image.pixelColor(16, 16).name(), "#fb8c00")

    def test_icon_score_treats_missing_width_neutrally(self):
        self.assertEqual(favicons._icon_score(0), favicons._icon_score(None))
        self.assertLess(favicons._icon_score(0), favicons._icon_score(2000))
        self.assertLess(favicons._icon_score(48), favicons._icon_score(0))

    def test_store_icon_replaces_only_with_better_score_deterministically(self):
        lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[])
        hosts = {}
        first = b"A" * 32
        better = b"B" * 32
        worse = b"C" * 32
        tied = b"D" * 32
        lib._store_icon(hosts, "www.example.com", 16, first)
        self.assertEqual(hosts["www.example.com"], first)
        self.assertEqual(hosts["example.com"], first)
        lib._store_icon(hosts, "www.example.com", 48, better)
        self.assertEqual(hosts["www.example.com"], better)
        self.assertEqual(hosts["example.com"], better)
        lib._store_icon(hosts, "www.example.com", 16, worse)
        self.assertEqual(hosts["www.example.com"], better)
        self.assertEqual(hosts["example.com"], better)
        lib._store_icon(hosts, "www.example.com", 48, tied)
        self.assertEqual(hosts["www.example.com"], better)
        self.assertEqual(hosts["example.com"], better)
        # Existing un-scored bytes are replaced by a good-width match.
        seeded = {"plain.example.org": b"S" * 32}
        lib._store_icon(seeded, "plain.example.org", 48, b"T" * 32)
        self.assertEqual(seeded["plain.example.org"], b"T" * 32)
        # Tiny/invalid payloads are ignored.
        lib._store_icon(seeded, "short.example.org", 48, b"x")
        self.assertNotIn("short.example.org", seeded)

    def test_sql_errors_are_logged_at_debug(self):
        class BadConnection:
            def execute(self, sql, params=()):
                if "sqlite_master" in sql:
                    return [
                        ("icon_mapping",),
                        ("favicons",),
                        ("favicon_bitmaps",),
                    ]
                if "table_info(favicons)" in sql:
                    return [(0, "id"), (1, "icon_type")]
                if "table_info(favicon_bitmaps)" in sql:
                    return [(0, "icon_id"), (1, "image_data")]
                raise sqlite3.OperationalError("synthetic query failure")

            def close(self):
                pass

        lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[])
        with mock.patch.object(
            favicons, "_open_sqlite_ro", return_value=BadConnection()
        ):
            with self.assertLogs("gatekeeper.ui.favicons", level="DEBUG") as logs:
                lib._read_chromium_db("/fake/Favicons", {})
        self.assertTrue(any("query failed" in line for line in logs.output))

    def test_provider_icon_names_are_well_formed_tuples(self):
        keys = [provider.key for provider in favicons.PROVIDERS]
        self.assertEqual(len(keys), len(set(keys)))
        for provider in favicons.PROVIDERS:
            with self.subTest(provider=provider.key):
                self.assertIsInstance(provider.icon_names, tuple)
                self.assertTrue(
                    all(
                        isinstance(name, str) and name.strip()
                        for name in provider.icon_names
                    )
                )
        self.assertEqual(
            favicons.PROVIDER_BY_KEY["slack"].icon_names, ("slack",)
        )
        self.assertEqual(
            favicons.PROVIDER_BY_KEY["duckduckgo"].icon_names,
            ("duckduckgo",),
        )
        self.assertEqual(
            favicons.PROVIDER_BY_KEY["archiveorg"].icon_names,
            ("internet-archive",),
        )
        self.assertEqual(
            favicons.PROVIDER_BY_KEY["tiktok"].icon_names, ("tiktok",)
        )
        # The provider lookup must query the full icon name, not iterate
        # characters of a string.
        finder = mock.Mock(return_value=None)
        with mock.patch.object(
            favicons.iconfiles, "find_icon_file", finder
        ):
            pm = favicons._provider_pixmap(
                favicons.PROVIDER_BY_KEY["slack"], 24
            )
        self.assertFalse(pm.isNull())
        self.assertEqual(finder.call_args_list, [mock.call("slack", 24)])

    def test_loaded_callbacks_run_for_sync_background_and_late_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            ff = _make_firefox_db(os.path.join(tmp, "ff"))
            lib = favicons.FaviconLibrary(firefox_dirs=[ff], chromium_dirs=[])
            calls = []
            lib.add_loaded_callback(lambda: calls.append("sync"))
            self.assertEqual(calls, [])
            lib.load_sync()
            self.assertEqual(calls, ["sync"])
            lib.add_loaded_callback(lambda: calls.append("late"))
            self.assertEqual(calls, ["sync", "late"])

        lib = favicons.FaviconLibrary(firefox_dirs=[], chromium_dirs=[])
        done = threading.Event()
        calls = []
        lib.add_loaded_callback(lambda: (calls.append("bg"), done.set()))
        lib.start_background_load()
        self.assertTrue(done.wait(3.0))
        self.assertEqual(calls, ["bg"])

    def test_app_info_decodes_bytes_process_path(self):
        info = appinfo.app_info(b"/opt/gk-no-such-binary")
        self.assertEqual(info.path, "/opt/gk-no-such-binary")
        self.assertFalse(info.path.startswith("b'"))
        info_args = appinfo.app_info(b"", [b"/opt/gk-no-such-binary", b"--flag"])
        self.assertEqual(info_args.path, "/opt/gk-no-such-binary")
        weird = appinfo.app_info(b"/opt/tool-\xff")
        self.assertEqual(weird.path, "/opt/tool-\ufffd")
        self.assertFalse(weird.path.startswith("b'"))
        icon = appinfo.app_icon(b"/usr/bin/curl", [], 24)
        self.assertFalse(icon.isNull())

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

    def test_app_info_handles_bytearray_and_memoryview_paths_and_args(self):
        info = appinfo.app_info(bytearray(b"/opt/gk-no-such-binary"))
        self.assertEqual(info.path, "/opt/gk-no-such-binary")
        self.assertFalse(info.path.startswith("bytearray"))
        info = appinfo.app_info(memoryview(b"/opt/tool-\xff"))
        self.assertEqual(info.path, "/opt/tool-\ufffd")
        self.assertFalse(info.path.startswith("b'"))

        info = appinfo.app_info(
            b"",
            [b"/usr/bin/python3", bytearray(b"-m"), memoryview(b"pytest")],
        )
        self.assertEqual(info.path, "/usr/bin/python3")
        self.assertEqual(info.name, "Python — pytest")
        self.assertNotIn("b'", info.name)

        nested = appinfo.app_info(
            "",
            [
                memoryview(b"/usr/bin/java"),
                (b"-jar", bytearray(b"/opt/private app.jar")),
            ],
        )
        self.assertEqual(nested.path, "/usr/bin/java")
        self.assertEqual(nested.name, "Java — private app.jar")
        self.assertIn("/opt/private app.jar", nested.description)

        for raw in (
            bytearray(b"/usr/bin/python3 -m pytest"),
            memoryview(b"/usr/bin/python3 -m pytest"),
        ):
            info = appinfo.app_info("", raw)
            self.assertEqual(info.path, "/usr/bin/python3")
            self.assertEqual(info.name, "Python — pytest")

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
