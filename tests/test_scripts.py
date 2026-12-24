"""Tests for Gatekeeper's launcher/install/rollback shell scripts.

All script invocations use temporary HOME/XDG directories; the real user
profile and installed application are never touched.
"""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gatekeeper import __version__  # noqa: E402
from gatekeeper.daemon_server import AlreadyRunningError  # noqa: E402


def _opensnitch_package_dir() -> Path | None:
    spec = importlib.util.find_spec("opensnitch")
    if spec is not None and spec.origin:
        return Path(spec.origin).resolve().parent
    return None


def _fake_user_site(home: Path, env: dict[str, str]) -> Path:
    probe_env = env.copy()
    probe_env["HOME"] = str(home)
    for name in ("PYTHONPATH", "PYTHONUSERBASE", "PYTHONHOME", "PYTHONNOUSERSITE"):
        probe_env.pop(name, None)
    result = subprocess.run(
        ["/usr/bin/python3", "-c", "import site; print(site.getusersitepackages())"],
        env=probe_env,
        cwd="/",
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return Path(result.stdout.strip().splitlines()[-1])


def _link_opensnitch_for_home(home: Path, env: dict[str, str]) -> None:
    """Expose the real opensnitch protobuf package in a fake HOME's user site.

    The scripts deliberately use a neutral HOME when under test; Python's
    user-site directory moves with HOME, while the OpenSnitch protobuf package
    may only be installed in the real user's site-packages.
    """
    package_dir = _opensnitch_package_dir()
    if package_dir is None:
        return
    user_site = _fake_user_site(home, env)
    user_site.mkdir(parents=True, exist_ok=True)
    target = user_site / "opensnitch"
    if not target.exists() and not target.is_symlink():
        target.symlink_to(package_dir, target_is_directory=True)


def _base_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    for name in (
        "PYTHONPATH",
        "PYTHONUSERBASE",
        "PYTHONHOME",
        "PYTHONNOUSERSITE",
        "GATEKEEPER_SOCKET",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_DESKTOP_DIR",
    ):
        env.pop(name, None)
    runtime_dir = home / ".runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    runtime_dir.chmod(0o700)
    env.update(
        {
            "HOME": str(home),
            "XDG_DATA_HOME": str(home / ".local" / "share"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "XDG_RUNTIME_DIR": str(runtime_dir),
            "QT_QPA_PLATFORM": "offscreen",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
    )
    return env


def _make_shadow_cwd(base: Path) -> Path:
    """Create a cwd with fake modules that must NOT shadow the real app."""
    cwd = base / "scratch-cwd"
    cwd.mkdir()
    (cwd / "grpc.py").write_text(
        "raise RuntimeError('fake cwd grpc.py was imported')\n", encoding="utf-8"
    )
    fake_pkg = cwd / "gatekeeper"
    fake_pkg.mkdir()
    (fake_pkg / "__init__.py").write_text(
        "raise RuntimeError('fake cwd gatekeeper package was imported')\n",
        encoding="utf-8",
    )
    (fake_pkg / "__main__.py").write_text(
        "import sys\nprint('FAKE CWD GATEKEEPER')\nsys.exit(42)\n", encoding="utf-8"
    )
    return cwd


class LauncherScriptTests(unittest.TestCase):
    def test_launcher_version_ignores_cwd_shadow_packages(self):
        with tempfile.TemporaryDirectory(prefix="gk-launcher-") as td:
            base = Path(td)
            home = base / "home"
            home.mkdir()
            env = _base_env(home)
            _link_opensnitch_for_home(home, env)
            shadow_cwd = _make_shadow_cwd(base)

            result = subprocess.run(
                [str(_ROOT / "scripts" / "gatekeeper"), "--version"],
                cwd=shadow_cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
            )
            self.assertNotIn("FAKE CWD GATEKEEPER", result.stdout)
            self.assertEqual(result.stdout.strip(), f"Gatekeeper {__version__}")

    def test_shell_scripts_pass_bash_syntax_check(self):
        scripts = sorted((_ROOT / "scripts").glob("*.sh"))
        scripts.extend(
            [
                _ROOT / "scripts" / "gatekeeper",
                _ROOT / "packaging" / "gatekeeper",
            ]
        )
        self.assertTrue(scripts)
        for script in scripts:
            with self.subTest(script=script.relative_to(_ROOT)):
                result = subprocess.run(
                    ["bash", "-n", str(script)],
                    cwd=_ROOT,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(
                    result.returncode,
                    0,
                    msg=f"bash -n failed for {script}:\n{result.stderr}",
                )


class InstallLocalScriptTests(unittest.TestCase):
    def test_preflight_fails_before_writing_when_dependencies_missing(self):
        with tempfile.TemporaryDirectory(prefix="gk-install-preflight-") as td:
            base = Path(td)
            home = base / "home"
            home.mkdir()
            env = _base_env(home)

            probe_env = env.copy()
            probe_env["PYTHONPATH"] = str(_ROOT)
            probe = subprocess.run(
                [
                    "/usr/bin/python3",
                    "-P",
                    "-c",
                    "import PyQt5.QtWidgets; import gatekeeper.proto_bridge",
                ],
                cwd="/",
                env=probe_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if probe.returncode == 0:
                self.skipTest(
                    "OpenSnitch protobuf is available without the user-site shim; "
                    "cannot simulate missing dependency"
                )

            result = subprocess.run(
                ["bash", str(_ROOT / "scripts" / "install-local.sh")],
                cwd=base,
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "dependencies", (result.stdout + result.stderr).lower()
            )
            self.assertFalse((home / ".local" / "bin" / "gatekeeper").exists())
            self.assertFalse(
                (home / ".local" / "share" / "applications" / "gatekeeper.desktop").exists()
            )
            self.assertFalse((home / "Desktop" / "Gatekeeper.desktop").exists())

    def test_install_replaces_symlinks_without_touching_targets(self):
        with tempfile.TemporaryDirectory(prefix="gk-install-local-") as td:
            base = Path(td)
            home = base / "home"
            home.mkdir()
            env = _base_env(home)
            _link_opensnitch_for_home(home, env)

            config_dir = home / ".config"
            config_dir.mkdir()
            (config_dir / "user-dirs.dirs").write_text(
                'XDG_DESKTOP_DIR="$HOME/Desktop"\n', encoding="utf-8"
            )
            data_home = base / "xdg-data"
            env["XDG_DATA_HOME"] = str(data_home)

            apps_dir = data_home / "applications"
            icon_dir = data_home / "icons" / "hicolor" / "256x256" / "apps"
            local_bin = home / ".local" / "bin"
            desktop_dir = home / "Desktop"
            for directory in (apps_dir, icon_dir, local_bin, desktop_dir):
                directory.mkdir(parents=True)

            victims_dir = base / "victims"
            victims_dir.mkdir()
            victim_specs = {
                icon_dir / "gatekeeper.png": (
                    victims_dir / "icon-target.png",
                    b"ORIGINAL ICON TARGET\n",
                ),
                apps_dir / "gatekeeper.desktop": (
                    victims_dir / "menu-target.desktop",
                    b"ORIGINAL MENU TARGET\n",
                ),
                desktop_dir / "Gatekeeper.desktop": (
                    victims_dir / "desktop-target.desktop",
                    b"ORIGINAL DESKTOP TARGET\n",
                ),
                local_bin / "gatekeeper": (
                    victims_dir / "launcher-target.bin",
                    b"ORIGINAL LAUNCHER TARGET\n",
                ),
            }
            for link_path, (target_path, contents) in victim_specs.items():
                target_path.write_bytes(contents)
                link_path.symlink_to(target_path)

            shadow_cwd = _make_shadow_cwd(base)
            result = subprocess.run(
                ["bash", str(_ROOT / "scripts" / "install-local.sh")],
                cwd=shadow_cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
            )

            # Pre-existing symlink targets must be untouched.
            for _link_path, (target_path, contents) in victim_specs.items():
                self.assertEqual(target_path.read_bytes(), contents)

            icon_path = icon_dir / "gatekeeper.png"
            menu_path = apps_dir / "gatekeeper.desktop"
            shortcut_path = desktop_dir / "Gatekeeper.desktop"
            launcher_path = local_bin / "gatekeeper"

            for regular_file in (icon_path, menu_path, shortcut_path):
                with self.subTest(path=regular_file.name):
                    self.assertFalse(
                        regular_file.is_symlink(),
                        f"{regular_file} should have been replaced by a regular file",
                    )
                    self.assertTrue(regular_file.is_file())

            self.assertEqual(stat.S_IMODE(icon_path.stat().st_mode), 0o644)
            self.assertTrue(icon_path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertEqual(stat.S_IMODE(menu_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(shortcut_path.stat().st_mode), 0o755)
            for desktop_file in (menu_path, shortcut_path):
                text = desktop_file.read_text(encoding="utf-8")
                self.assertIn(f'Exec="{_ROOT}/scripts/gatekeeper"', text)
                self.assertIn("Icon=gatekeeper", text)

            self.assertTrue(launcher_path.is_symlink())
            self.assertEqual(
                os.readlink(launcher_path), str(_ROOT / "scripts" / "gatekeeper")
            )
            # Temp files are cleaned up.
            for directory in (apps_dir, icon_dir, local_bin, desktop_dir):
                self.assertEqual(
                    [p.name for p in directory.iterdir() if p.name.startswith(".")],
                    [],
                    msg=f"leftover temporary files in {directory}",
                )

            expected = {
                f"Installed: {launcher_path}",
                f"Installed: {menu_path}",
                f"Installed: {shortcut_path}",
            }
            self.assertTrue(expected.issubset(set(result.stdout.splitlines())))


class ApplicationAlreadyRunningTests(unittest.TestCase):
    def test_already_running_is_informational_and_returns_zero(self):
        from gatekeeper.gui import application

        class FakeSignal:
            def connect(self, *_args, **_kwargs):
                pass

        class FakeApp:
            def __init__(self, _argv):
                self.aboutToQuit = FakeSignal()

            @staticmethod
            def setAttribute(*_args, **_kwargs):
                pass

            @staticmethod
            def platformName():
                return "offscreen"

            def setApplicationName(self, *_args):
                pass

            def setOrganizationName(self, *_args):
                pass

            def setApplicationVersion(self, *_args):
                pass

            def setDesktopFileName(self, *_args):
                pass

            def setQuitOnLastWindowClosed(self, *_args):
                pass

        fake_server = mock.MagicMock()
        fake_server.service = object()
        fake_server.start.side_effect = AlreadyRunningError(
            "Gatekeeper is already running for this socket."
        )
        fake_controller = mock.MagicMock()
        fake_bridge = mock.MagicMock()

        with mock.patch.object(application, "QApplication", FakeApp), \
                mock.patch.object(application, "QSettings", mock.MagicMock()), \
                mock.patch.object(application, "CoreBridge", return_value=fake_bridge), \
                mock.patch.object(application, "GatekeeperServer", return_value=fake_server), \
                mock.patch.object(
                    application, "GatekeeperController", return_value=fake_controller
                ), \
                mock.patch.object(application, "apply_theme"), \
                mock.patch("os.umask", return_value=0o022):
            stderr = mock.patch("sys.stderr")
            with stderr as err:
                code = application.main(["--background"])

        self.assertEqual(code, 0)
        fake_controller.shutdown.assert_called()
        written = "".join(call.args[0] for call in err.write.call_args_list)
        self.assertIn("already running", written.lower())
        self.assertIn("tray", written.lower())


if __name__ == "__main__":
    unittest.main()
