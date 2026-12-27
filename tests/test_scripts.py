"""Tests for Gatekeeper's launcher/install/cutover/rollback shell scripts.

All script invocations use temporary HOME/XDG directories, temporary sockets
and fake sudo/stock-UI/Gatekeeper shims; the real user profile, installed
application, processes and system paths are never touched.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import shutil
import signal
import socket as socketlib
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from gatekeeper import __version__  # noqa: E402
from gatekeeper.daemon_server import AlreadyRunningError  # noqa: E402

_MAIN_CATEGORIES = {
    "AudioVideo",
    "Audio",
    "Video",
    "Development",
    "Education",
    "Game",
    "Graphics",
    "Network",
    "Office",
    "Science",
    "Settings",
    "System",
    "Utility",
}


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
        "GATEKEEPER_DEFAULT_SOCKET",
        "GATEKEEPER_ETC_DIR",
        "GATEKEEPER_STOCK_UI",
        "GATEKEEPER_POLL_INTERVAL",
        "XDG_DATA_HOME",
        "XDG_DATA_DIRS",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "XDG_DESKTOP_DIR",
        "FAKE_SUDO_LOG",
        "FAKE_SUDO_FAIL_CMD",
        "FAKE_SUDO_V_FAIL",
        "FAKE_PGREP_FILE",
        "FAKE_STOCK_UI_PIDFILE",
        "FAKE_STOCK_UI_SNAPSHOT",
        "FAKE_STOCK_UI_MODE",
        "FAKE_GATEKEEPER_MODE",
        "FAKE_GATEKEEPER_LOG",
        "FAKE_GATEKEEPER_MUTATE_RULES",
        "FAKE_INSTALL_LOG",
        "FAKE_INSTALL_FAIL",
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
            "XDG_STATE_HOME": str(home / ".local" / "state"),
            "XDG_DATA_DIRS": str(home / ".local" / "share"),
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


def _write_exec(path: Path, text: str, mode: int = 0o755) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(text).lstrip(), encoding="utf-8")
    path.chmod(mode)


def _kill_pid(pid: int) -> None:
    if pid <= 1:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    for _ in range(40):
        try:
            os.kill(pid, 0)
        except OSError:
            return
        try:
            stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            if ") Z " in stat_text:
                return
        except OSError:
            return
        time.sleep(0.02)
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGKILL)


def _read_pidfile(path: Path) -> int | None:
    try:
        value = path.read_text(encoding="utf-8").strip()
        return int(value)
    except (OSError, ValueError):
        return None


class ScriptEnv:
    """Hermetic temp HOME/XDG environment with fake sudo/pgrep/stock UI."""

    def __init__(self, prefix: str):
        self._td = tempfile.TemporaryDirectory(prefix=prefix)
        self.base = Path(self._td.name)
        self.home = self.base / "home"
        self.home.mkdir()
        self.bin = self.base / "fakebin"
        self.bin.mkdir()
        self.env = _base_env(self.home)
        self.env["PATH"] = f"{self.bin}:{self.env.get('PATH', '')}"
        self.env["GATEKEEPER_POLL_INTERVAL"] = "0.01"
        self.env["GATEKEEPER_DEFAULT_SOCKET"] = f"unix://{self.base / 'osui.sock'}"
        self.env["GATEKEEPER_ETC_DIR"] = str(self.base / "etc" / "opensnitchd")
        self.env["FAKE_SUDO_LOG"] = str(self.base / "sudo.log")
        self.stock_ui = self.bin / "fake-opensnitch-ui"
        self.env["GATEKEEPER_STOCK_UI"] = str(self.stock_ui)
        self.stock_ui_pidfile = self.base / "stock-ui.pid"
        self.stock_ui_snapshot = self.base / "stock-ui-snapshot.json"
        self.env["FAKE_STOCK_UI_PIDFILE"] = str(self.stock_ui_pidfile)
        self.env["FAKE_STOCK_UI_SNAPSHOT"] = str(self.stock_ui_snapshot)
        self._sockets: list[socketlib.socket] = []
        self._procs: list[subprocess.Popen] = []
        self._pidfiles: list[Path] = []
        self._pids: list[int] = []
        _link_opensnitch_for_home(self.home, self.env)
        self._write_fakes()

    @property
    def socket_path(self) -> Path:
        return Path(self.env["GATEKEEPER_DEFAULT_SOCKET"][len("unix://") :])

    @property
    def etc_dir(self) -> Path:
        return Path(self.env["GATEKEEPER_ETC_DIR"])

    @property
    def state_file(self) -> Path:
        return self.home / ".local" / "state" / "gatekeeper" / "install-state.json"

    def _write_fakes(self) -> None:
        _write_exec(
            self.bin / "sudo",
            r"""
            #!/bin/sh
            if [ -n "${FAKE_SUDO_LOG:-}" ]; then
              printf '%s\n' "$*" >> "$FAKE_SUDO_LOG"
            fi
            if [ "${1:-}" = "-v" ]; then
              [ "${FAKE_SUDO_V_FAIL:-0}" = "1" ] && exit 1
              exit 0
            fi
            if [ "${1:-}" = "--" ]; then shift; fi
            if [ -n "${FAKE_SUDO_FAIL_CMD:-}" ] && [ "${1:-}" = "$FAKE_SUDO_FAIL_CMD" ]; then
              echo "fake sudo: injected failure for $1" >&2
              exit 1
            fi
            exec "$@"
            """,
        )
        _write_exec(
            self.bin / "pgrep",
            r"""
            #!/bin/sh
            if [ -n "${FAKE_PGREP_FILE:-}" ] && [ -s "$FAKE_PGREP_FILE" ]; then
              cat "$FAKE_PGREP_FILE"
              exit 0
            fi
            exit 1
            """,
        )
        _write_exec(
            self.stock_ui,
            r"""
            #!/usr/bin/python3
            import json
            import os
            import socket
            import sys
            import time

            pidfile = os.environ.get("FAKE_STOCK_UI_PIDFILE")
            if pidfile:
                with open(pidfile, "w", encoding="utf-8") as handle:
                    handle.write(str(os.getpid()))
            snapshot = os.environ.get("FAKE_STOCK_UI_SNAPSHOT")
            if snapshot:
                etc = os.environ.get("GATEKEEPER_ETC_DIR", "/etc/opensnitchd")
                home = os.environ.get("HOME", "")
                data = {}
                config_home = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
                paths = {
                    "settings": os.path.join(config_home, "opensnitch", "settings.conf"),
                    "default_config": os.path.join(etc, "default-config.json"),
                    "system_fw": os.path.join(etc, "system-fw.json"),
                }
                for key, path in paths.items():
                    try:
                        with open(path, encoding="utf-8", errors="replace") as handle:
                            data[key] = handle.read()
                    except OSError:
                        data[key] = None
                with open(snapshot, "w", encoding="utf-8") as handle:
                    json.dump(data, handle)
            if os.environ.get("FAKE_STOCK_UI_MODE") == "exit":
                print("fake stock ui refusing to start", file=sys.stderr, flush=True)
                sys.exit(1)
            uri = os.environ.get("GATEKEEPER_DEFAULT_SOCKET", "")
            if not uri.startswith("unix://"):
                sys.exit(2)
            path = uri[len("unix://"):]
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(path)
            os.chmod(path, 0o640)
            server.listen(16)
            server.settimeout(0.2)
            while True:
                try:
                    conn, _addr = server.accept()
                    conn.close()
                except socket.timeout:
                    continue
                except OSError:
                    time.sleep(0.05)
            """,
        )

    def make_etc_fixture(self, nested: bool = True) -> Path:
        etc = self.etc_dir
        etc.mkdir(parents=True, exist_ok=True)
        (etc / "default-config.json").write_text(
            '{"defaultAction":"deny"}\n', encoding="utf-8"
        )
        (etc / "system-fw.json").write_text('{"enabled":false}\n', encoding="utf-8")
        rules = etc / "rules"
        rules.mkdir()
        (rules / "allow-firefox.json").write_text(
            '{"name":"allow-firefox"}\n', encoding="utf-8"
        )
        if nested:
            sub = rules / "sub"
            sub.mkdir()
            (sub / "nested.json").write_text(
                '{"name":"nested-rule"}\n', encoding="utf-8"
            )
        return etc

    def make_home_fixture(self) -> None:
        cfg = self.home / ".config" / "opensnitch"
        cfg.mkdir(parents=True, exist_ok=True)
        (cfg / "settings.conf").write_text(
            "[General]\nnode=old-node\n", encoding="utf-8"
        )
        autostart = self.home / ".config" / "autostart"
        autostart.mkdir(parents=True, exist_ok=True)
        (autostart / "opensnitch_ui.desktop").write_text(
            "[Desktop Entry]\nName=OpenSnitch\nExec=/usr/bin/opensnitch-ui\n",
            encoding="utf-8",
        )

    def make_fake_repo(self) -> Path:
        repo = self.base / "fake-repo"
        scripts = repo / "scripts"
        scripts.mkdir(parents=True)
        for name in ("backup-cutover.sh", "rollback.sh"):
            shutil.copy2(_ROOT / "scripts" / name, scripts / name)
            (scripts / name).chmod(0o755)
        _write_exec(
            scripts / "gatekeeper",
            r"""
            #!/usr/bin/env bash
            set -euo pipefail
            REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
            export PYTHONPATH="${REPO_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
            exec /usr/bin/python3 -P -m gatekeeper "$@"
            """,
        )
        _write_exec(
            scripts / "install-local.sh",
            r"""
            #!/usr/bin/env bash
            set -euo pipefail
            if [[ -n "${FAKE_INSTALL_LOG:-}" ]]; then
              echo "install-local-invoked $*" >> "$FAKE_INSTALL_LOG"
            fi
            if [[ "${FAKE_INSTALL_FAIL:-0}" == "1" ]]; then
              echo "fake install-local failure" >&2
              exit 1
            fi
            """,
        )
        pkg = repo / "gatekeeper"
        (pkg / "gui").mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "daemon_server.py").write_text("", encoding="utf-8")
        (pkg / "gui" / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "gui" / "application.py").write_text("", encoding="utf-8")
        (pkg / "gui" / "main_window.py").write_text("", encoding="utf-8")
        (pkg / "__main__.py").write_text(
            textwrap.dedent(
                r"""
                import argparse
                import json
                import os
                import socket
                import sys
                import time

                parser = argparse.ArgumentParser()
                parser.add_argument("--socket", default="unix:///tmp/osui.sock")
                parser.add_argument("--background", action="store_true")
                parser.add_argument("--debug", action="store_true")
                args, _unknown = parser.parse_known_args()
                path = args.socket[len("unix://"):] if args.socket.startswith("unix://") else args.socket
                existed = os.path.lexists(path)
                log = os.environ.get("FAKE_GATEKEEPER_LOG")
                if log:
                    with open(log, "a", encoding="utf-8") as handle:
                        handle.write(json.dumps({
                            "argv": sys.argv[1:],
                            "socket_existed": existed,
                            "path": path,
                        }) + "\n")
                mode = os.environ.get("FAKE_GATEKEEPER_MODE", "ok")
                if mode == "exit":
                    print("fake gatekeeper: simulated startup failure", file=sys.stderr, flush=True)
                    sys.exit(1)
                mutate = os.environ.get("FAKE_GATEKEEPER_MUTATE_RULES")
                etc = os.environ.get("GATEKEEPER_ETC_DIR")
                if mutate and etc:
                    rules = os.path.join(etc, "rules")
                    files = []
                    for root, _dirs, names in os.walk(rules):
                        for name in sorted(names):
                            files.append(os.path.join(root, name))
                    files.sort()
                    if mutate == "add":
                        os.makedirs(rules, exist_ok=True)
                        with open(os.path.join(rules, "added-rule.json"), "w", encoding="utf-8") as handle:
                            handle.write("{}\n")
                    elif mutate == "remove" and files:
                        os.unlink(files[0])
                    elif mutate == "modify" and files:
                        with open(files[0], "a", encoding="utf-8") as handle:
                            handle.write("\n# modified\n")
                if not args.socket.startswith("unix://"):
                    print("unsupported socket", file=sys.stderr, flush=True)
                    sys.exit(2)
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    server.bind(path)
                except OSError as exc:
                    print(f"fake gatekeeper bind failed: {exc}", file=sys.stderr, flush=True)
                    sys.exit(1)
                os.chmod(path, 0o600 if mode == "badmode" else 0o640)
                server.listen(16)
                server.settimeout(0.2)
                if mode != "no-connect":
                    print("node notifications stream online", flush=True)
                while True:
                    try:
                        conn, _addr = server.accept()
                        conn.close()
                    except socket.timeout:
                        continue
                    except OSError:
                        time.sleep(0.05)
                """
            ).lstrip(),
            encoding="utf-8",
        )
        self.env["FAKE_INSTALL_LOG"] = str(self.base / "install.log")
        return repo

    def start_fake_gatekeeper(self, repo: Path, socket_uri: str | None = None) -> subprocess.Popen:
        socket_uri = socket_uri or self.env["GATEKEEPER_DEFAULT_SOCKET"]
        proc = subprocess.Popen(
            [
                str(repo / "scripts" / "gatekeeper"),
                "--socket",
                socket_uri,
                "--background",
                "--debug",
            ],
            env=self.env,
            cwd=self.base,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        self._procs.append(proc)
        pidfile = self.home / ".cache" / "gatekeeper" / "gatekeeper.pid"
        pidfile.parent.mkdir(parents=True, exist_ok=True)
        pidfile.write_text(str(proc.pid), encoding="utf-8")
        self.track_pid(proc.pid)
        socket_path = Path(socket_uri[len("unix://") :])
        for _ in range(150):
            if socket_path.exists():
                break
            if proc.poll() is not None:
                break
            time.sleep(0.02)
        return proc

    def make_live_listener(self, path: Path | None = None) -> socketlib.socket:
        path = path or self.socket_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        server = socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM)
        server.bind(str(path))
        server.listen(8)
        self._sockets.append(server)
        return server

    def make_stale_socket(self, path: Path | None = None) -> Path:
        path = path or self.socket_path
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        server = socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM)
        server.bind(str(path))
        server.close()
        return path

    def track_pid(self, pid: int) -> None:
        self._pids.append(pid)

    def track_pidfile(self, path: Path) -> None:
        self._pidfiles.append(path)

    def run(
        self, script: Path, *args: str, timeout: int = 60, extra_env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess:
        env = self.env.copy()
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", str(script), *args],
            cwd=self.base,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def cleanup_processes(self) -> None:
        for server in self._sockets:
            with contextlib.suppress(OSError):
                server.close()
        self._sockets.clear()
        for proc in self._procs:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(timeout=1)
        self._procs.clear()
        pidfiles = [
            self.home / ".cache" / "gatekeeper" / "gatekeeper.pid",
            self.stock_ui_pidfile,
            *self._pidfiles,
        ]
        for pidfile in pidfiles:
            pid = _read_pidfile(pidfile)
            if pid is not None:
                _kill_pid(pid)
        for pid in self._pids:
            _kill_pid(pid)
        self._pids.clear()

    def __enter__(self) -> "ScriptEnv":
        return self

    def __exit__(self, *_exc) -> None:
        self.cleanup_processes()
        self._td.cleanup()


def _combined(result: subprocess.CompletedProcess) -> str:
    return (result.stdout or "") + (result.stderr or "")


def _parse_manifest(manifest: Path) -> list[tuple[str, str]]:
    entries = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        digest, path = line.split("  ", 1)
        entries.append((digest, path))
    return entries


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

    def test_desktop_entry_has_single_main_category_and_test_runner_is_pinned(self):
        desktop = (_ROOT / "scripts" / "gatekeeper.desktop").read_text(encoding="utf-8")
        categories = next(
            line.split("=", 1)[1]
            for line in desktop.splitlines()
            if line.startswith("Categories=")
        ).split(";")
        main = [c for c in categories if c in _MAIN_CATEGORIES]
        self.assertEqual(len(main), 1, msg=f"expected one main category, got {categories}")
        self.assertEqual(main, ["System"])

        descriptor = shutil.which("desktop-file-validate")
        if descriptor:
            result = subprocess.run(
                [descriptor, "--no-hints", str(_ROOT / "scripts" / "gatekeeper.desktop")],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, msg=result.stdout + result.stderr)

        test_sh = (_ROOT / "scripts" / "test.sh").read_text(encoding="utf-8")
        self.assertIn("/usr/bin/python3", test_sh)
        self.assertIn('"$PYTHON_BIN" -P', test_sh)
        self.assertIn("version_info >= (3, 11)", test_sh)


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
            self.assertFalse(
                (home / ".local" / "state" / "gatekeeper" / "install-state.json").exists()
            )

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
                self.assertIn("Categories=System;Security;Monitor;", text)

            self.assertTrue(launcher_path.is_symlink())
            self.assertEqual(
                os.readlink(launcher_path), str(_ROOT / "scripts" / "gatekeeper")
            )
            state = json.loads(
                (home / ".local" / "state" / "gatekeeper" / "install-state.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(state["data_home"], str(data_home))
            self.assertEqual(
                set(state["artifacts"]), {"launcher", "menu", "icon", "shortcut"}
            )
            for entry in state["artifacts"].values():
                self.assertNotIn("backup", entry)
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

    def test_regular_files_backed_up_and_rollback_restores_them(self):
        with ScriptEnv("gk-install-regular-") as env:
            data_home = env.home / ".local" / "share"
            apps_dir = data_home / "applications"
            icon_dir = data_home / "icons" / "hicolor" / "256x256" / "apps"
            local_bin = env.home / ".local" / "bin"
            desktop_dir = env.home / "Desktop"
            for directory in (apps_dir, icon_dir, local_bin, desktop_dir):
                directory.mkdir(parents=True)
            originals = {
                local_bin / "gatekeeper": (b"MY OWN LAUNCHER\n", 0o750),
                apps_dir / "gatekeeper.desktop": (b"[Desktop Entry]\nName=Mine\n", 0o600),
                icon_dir / "gatekeeper.png": (b"MY OWN ICON\n", 0o640),
                desktop_dir / "Gatekeeper.desktop": (b"MY OWN SHORTCUT\n", 0o700),
            }
            for path, (contents, mode) in originals.items():
                path.write_bytes(contents)
                path.chmod(mode)

            result = env.run(_ROOT / "scripts" / "install-local.sh")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertIn("Backed up pre-existing file:", result.stdout)

            state = json.loads(env.state_file.read_text(encoding="utf-8"))
            for entry in state["artifacts"].values():
                backup = Path(entry["backup"])
                self.assertTrue(backup.is_file())
                self.assertEqual(backup.read_bytes(), originals[Path(entry["path"])][0])
            self.assertTrue((local_bin / "gatekeeper").is_symlink())

            rollback = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertTrue(env.stock_ui_snapshot.is_file())
            for path, (contents, mode) in originals.items():
                self.assertTrue(path.is_file(), msg=str(path))
                self.assertFalse(path.is_symlink(), msg=str(path))
                self.assertEqual(path.read_bytes(), contents, msg=str(path))
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, msg=str(path))
            self.assertFalse(env.state_file.exists())
            self.assertIn("Restored pre-existing file:", rollback.stdout)

    def test_fallback_xdg_data_dirs_recorded_and_rollback_cleans_actual_paths(self):
        with ScriptEnv("gk-install-fallback-") as env:
            blocker = env.base / "not-a-dir"
            blocker.write_text("x", encoding="utf-8")
            env.env["XDG_DATA_HOME"] = str(blocker / "data")
            fallback = env.base / "fallback-share"
            fallback.mkdir()
            env.env["XDG_DATA_DIRS"] = f"{fallback}:/usr/share"

            result = env.run(_ROOT / "scripts" / "install-local.sh")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            menu = fallback / "applications" / "gatekeeper.desktop"
            icon = fallback / "icons" / "hicolor" / "256x256" / "apps" / "gatekeeper.png"
            self.assertTrue(menu.is_file())
            self.assertTrue(icon.is_file())
            self.assertFalse((env.home / ".local" / "share" / "applications" / "gatekeeper.desktop").exists())
            state = json.loads(env.state_file.read_text(encoding="utf-8"))
            self.assertEqual(state["data_home"], str(fallback))

            rollback = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertFalse(menu.exists())
            self.assertFalse(icon.exists())
            self.assertFalse((env.home / ".local" / "bin" / "gatekeeper").exists())
            self.assertFalse((env.home / "Desktop" / "Gatekeeper.desktop").exists())
            self.assertFalse(env.state_file.exists())

    def test_reinstall_with_changed_xdg_data_home_rollback_cleans_all_paths_and_restores_backup(self):
        with ScriptEnv("gk-install-xdg-change-") as env:
            data_a = env.base / "xdg-data-a"
            data_b = env.base / "xdg-data-b"
            apps_a = data_a / "applications"
            icon_dir_a = data_a / "icons" / "hicolor" / "256x256" / "apps"
            apps_b = data_b / "applications"
            icon_dir_b = data_b / "icons" / "hicolor" / "256x256" / "apps"
            for directory in (apps_a, icon_dir_a, apps_b, icon_dir_b):
                directory.mkdir(parents=True)

            menu_a = apps_a / "gatekeeper.desktop"
            menu_a.write_text("USER MENU A\n", encoding="utf-8")
            menu_a.chmod(0o600)

            env.env["XDG_DATA_HOME"] = str(data_a)
            first = env.run(_ROOT / "scripts" / "install-local.sh")
            self.assertEqual(first.returncode, 0, msg=_combined(first))
            state_a = json.loads(env.state_file.read_text(encoding="utf-8"))
            backup_a = Path(state_a["artifacts"]["menu"]["backup"])
            self.assertTrue(backup_a.is_file())
            self.assertEqual(backup_a.read_text(encoding="utf-8"), "USER MENU A\n")

            env.env["XDG_DATA_HOME"] = str(data_b)
            second = env.run(_ROOT / "scripts" / "install-local.sh")
            self.assertEqual(second.returncode, 0, msg=_combined(second))
            state_b = json.loads(env.state_file.read_text(encoding="utf-8"))
            self.assertEqual(
                state_b["artifacts"]["menu"]["path"],
                str(apps_b / "gatekeeper.desktop"),
            )
            self.assertNotIn("backup", state_b["artifacts"]["menu"])
            previous = state_b.get("previous_artifacts", [])
            previous_menu_a = [
                entry
                for entry in previous
                if entry.get("kind") == "menu" and entry.get("path") == str(menu_a)
            ]
            self.assertEqual(len(previous_menu_a), 1)
            self.assertEqual(previous_menu_a[0]["backup"], str(backup_a))
            self.assertTrue(backup_a.is_file())
            self.assertTrue((apps_b / "gatekeeper.desktop").is_file())
            self.assertTrue((icon_dir_a / "gatekeeper.png").is_file())
            self.assertTrue((icon_dir_b / "gatekeeper.png").is_file())

            rollback = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertEqual(menu_a.read_text(encoding="utf-8"), "USER MENU A\n")
            self.assertEqual(stat.S_IMODE(menu_a.stat().st_mode), 0o600)
            self.assertFalse((icon_dir_a / "gatekeeper.png").exists())
            self.assertFalse((apps_b / "gatekeeper.desktop").exists())
            self.assertFalse((icon_dir_b / "gatekeeper.png").exists())
            self.assertFalse((env.home / ".local" / "bin" / "gatekeeper").exists())
            self.assertFalse((env.home / "Desktop" / "Gatekeeper.desktop").exists())
            self.assertFalse(env.state_file.exists())
            self.assertIn("Restored pre-existing file:", rollback.stdout)

    def test_rollback_preserves_modified_installed_file_and_keeps_backup(self):
        with ScriptEnv("gk-install-modified-") as env:
            apps_dir = env.home / ".local" / "share" / "applications"
            apps_dir.mkdir(parents=True)
            menu = apps_dir / "gatekeeper.desktop"
            menu.write_text("[Desktop Entry]\nName=Mine\n", encoding="utf-8")
            menu.chmod(0o600)
            result = env.run(_ROOT / "scripts" / "install-local.sh")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            state = json.loads(env.state_file.read_text(encoding="utf-8"))
            backup = Path(state["artifacts"]["menu"]["backup"])
            menu.write_text("[Desktop Entry]\nName=User Changed\n", encoding="utf-8")

            rollback = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertEqual(
                menu.read_text(encoding="utf-8"), "[Desktop Entry]\nName=User Changed\n"
            )
            self.assertTrue(backup.is_file())
            self.assertTrue(env.state_file.is_file())
            self.assertIn("not restoring pre-existing", rollback.stdout)
            self.assertFalse((env.home / ".local" / "bin" / "gatekeeper").exists())


class BackupCutoverScriptTests(unittest.TestCase):
    def test_help_and_invalid_arguments(self):
        script = _ROOT / "scripts" / "backup-cutover.sh"
        with ScriptEnv("gk-cutover-args-") as env:
            result = env.run(script, "--help")
            self.assertEqual(result.returncode, 0)
            self.assertIn("Usage:", result.stdout)
            self.assertIn("--backup-dir", result.stdout)

            result = env.run(script, "--bogus")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Unknown argument", result.stderr)

            result = env.run(script, "--backup-dir")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Missing value for --backup-dir", result.stderr)

            result = env.run(script, "--backup-dir=")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Missing value for --backup-dir", result.stderr)

    def test_successful_cutover_backs_up_recursively_and_starts_gatekeeper(self):
        with ScriptEnv("gk-cutover-ok-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            env.make_stale_socket()
            repo = env.make_fake_repo()
            env.env["FAKE_GATEKEEPER_LOG"] = str(env.base / "gatekeeper-invocations.log")

            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertIn("Backup complete", result.stdout)
            self.assertIn("Config and existing rules are unchanged.", result.stdout)
            self.assertIn("Gatekeeper is running", result.stdout)

            backups = list(env.home.glob("gatekeeper-backup-*"))
            self.assertEqual(len(backups), 1)
            backup = backups[0]
            for rel in (
                "etc/default-config.json",
                "etc/system-fw.json",
                "etc/rules/allow-firefox.json",
                "etc/rules/sub/nested.json",
                "config/settings.conf",
                "autostart/opensnitch_ui.desktop",
            ):
                self.assertTrue((backup / rel).is_file(), rel)

            manifest = _parse_manifest(backup / "SHA256SUMS")
            paths = {path for _digest, path in manifest}
            self.assertIn(str(env.etc_dir / "rules" / "sub" / "nested.json"), paths)
            self.assertIn(str(env.etc_dir / "rules" / "allow-firefox.json"), paths)
            self.assertIn(str(env.home / ".config" / "opensnitch" / "settings.conf"), paths)
            for digest, path in manifest:
                if f"{os.sep}rules{os.sep}" in path:
                    rel = path.split(f"{os.sep}rules{os.sep}", 1)[1]
                    candidate = backup / "etc" / "rules" / rel
                elif path.endswith("settings.conf"):
                    candidate = backup / "config" / "settings.conf"
                elif path.endswith("opensnitch_ui.desktop"):
                    candidate = backup / "autostart" / "opensnitch_ui.desktop"
                else:
                    candidate = backup / "etc" / Path(path).name
                self.assertEqual(
                    hashlib.sha256(candidate.read_bytes()).hexdigest(), digest, path
                )
            metadata = (backup / "etc" / "METADATA").read_text(encoding="utf-8")
            self.assertIn(str(env.etc_dir / "default-config.json"), metadata)
            inventory = (backup / "etc" / "RULES_INVENTORY").read_bytes()
            self.assertIn(b"allow-firefox.json", inventory)
            self.assertIn(b"nested.json", inventory)

            autostart_dir = env.home / ".config" / "autostart"
            self.assertFalse((autostart_dir / "opensnitch_ui.desktop").exists())
            self.assertTrue((autostart_dir / "opensnitch_ui.desktop.disabled").is_file())
            gk_desktop = (autostart_dir / "gatekeeper.desktop").read_text(encoding="utf-8")
            self.assertIn(f'Exec="{repo}/scripts/gatekeeper" --socket "{env.env["GATEKEEPER_DEFAULT_SOCKET"]}" --background', gk_desktop)
            self.assertIn("Categories=System;Security;Monitor;", gk_desktop)
            self.assertNotIn("Network;", gk_desktop)
            install_log = (env.base / "install.log").read_text(encoding="utf-8")
            self.assertIn("install-local-invoked", install_log)

            sock = env.socket_path
            self.assertTrue(sock.exists())
            st = sock.lstat()
            self.assertTrue(stat.S_ISSOCK(st.st_mode))
            self.assertEqual(st.st_uid, os.getuid())
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
            log_lines = [
                json.loads(line)
                for line in (env.base / "gatekeeper-invocations.log")
                .read_text(encoding="utf-8")
                .splitlines()
                if line.strip()
            ]
            self.assertEqual(len(log_lines), 1)
            argv = log_lines[0]["argv"]
            self.assertIn("--socket", argv)
            self.assertIn(env.env["GATEKEEPER_DEFAULT_SOCKET"], argv)
            self.assertIn("--background", argv)
            self.assertIn("--debug", argv)
            self.assertFalse(log_lines[0]["socket_existed"])

    def test_cutover_refuses_live_socket(self):
        with ScriptEnv("gk-cutover-live-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            listener = env.make_live_listener()
            try:
                result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            finally:
                listener.close()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Something is still listening", _combined(result))
            self.assertFalse((env.base / "install.log").exists())
            autostart = env.home / ".config" / "autostart"
            self.assertTrue((autostart / "opensnitch_ui.desktop").is_file())
            self.assertFalse((autostart / "gatekeeper.desktop").exists())
            self.assertFalse((env.base / "gatekeeper-invocations.log").exists())

    def test_cutover_refuses_foreign_file_at_socket_path(self):
        with ScriptEnv("gk-cutover-foreign-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            env.socket_path.parent.mkdir(parents=True, exist_ok=True)
            env.socket_path.write_text("do not delete\n", encoding="utf-8")

            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("socket", _combined(result).lower())
            self.assertEqual(env.socket_path.read_text(encoding="utf-8"), "do not delete\n")
            self.assertFalse((env.base / "install.log").exists())
            self.assertTrue(
                (env.home / ".config" / "autostart" / "opensnitch_ui.desktop").is_file()
            )

    def test_cutover_fails_on_rules_find_error(self):
        with ScriptEnv("gk-cutover-find-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            env.env["FAKE_SUDO_FAIL_CMD"] = "find"
            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Failed to list files under", _combined(result))
            self.assertFalse((env.base / "install.log").exists())
            self.assertTrue(
                (env.home / ".config" / "autostart" / "opensnitch_ui.desktop").is_file()
            )

    def test_cutover_verification_detects_added_removed_or_modified_rules(self):
        for mode in ("add", "remove", "modify"):
            with self.subTest(mode=mode), ScriptEnv(f"gk-cutover-{mode}-") as env:
                env.make_etc_fixture()
                env.make_home_fixture()
                repo = env.make_fake_repo()
                env.env["FAKE_GATEKEEPER_MUTATE_RULES"] = mode
                result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
                self.assertNotEqual(result.returncode, 0, msg=_combined(result))
                combined = _combined(result)
                self.assertIn("CHANGED", combined)
                self.assertIn("OpenSnitch config/rules changed during cutover", combined)

    def test_cutover_failure_after_stopping_stock_ui_cleans_up_and_reports_recovery(self):
        with ScriptEnv("gk-cutover-fail-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            env.env["FAKE_GATEKEEPER_MODE"] = "exit"

            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            combined = _combined(result)
            self.assertIn(
                "WARNING: cutover failed after the stock OpenSnitch UI was stopped",
                combined,
            )
            self.assertIn("Recovery:", combined)
            self.assertIn("rollback.sh", combined)
            self.assertIn("Gatekeeper log:", combined)
            autostart = env.home / ".config" / "autostart"
            self.assertEqual(list(autostart.glob(".gatekeeper.desktop.*")), [])
            self.assertTrue((autostart / "gatekeeper.desktop").is_file())
            self.assertTrue((autostart / "opensnitch_ui.desktop.disabled").is_file())
            self.assertIn("simulated startup failure", _combined(result))

    def test_cutover_fails_on_wrong_socket_permissions(self):
        with ScriptEnv("gk-cutover-perm-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            env.env["FAKE_GATEKEEPER_MODE"] = "badmode"
            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            combined = _combined(result)
            self.assertIn("Socket ownership/permissions are wrong", combined)
            self.assertIn("WARNING: cutover failed", combined)

    def test_cutover_warns_on_custom_socket_and_passes_socket_explicitly(self):
        with ScriptEnv("gk-cutover-custom-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            custom = env.base / "custom.sock"
            custom_uri = f"unix://{custom}"
            env.env["GATEKEEPER_SOCKET"] = custom_uri
            env.env["FAKE_GATEKEEPER_LOG"] = str(env.base / "gatekeeper-invocations.log")

            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertIn("WARNING: custom GATEKEEPER_SOCKET", result.stdout)
            self.assertTrue(custom.exists())
            self.assertFalse(env.socket_path.exists())
            gk_desktop = (
                env.home / ".config" / "autostart" / "gatekeeper.desktop"
            ).read_text(encoding="utf-8")
            self.assertIn(f'--socket "{custom_uri}"', gk_desktop)
            log_lines = [
                json.loads(line)
                for line in (env.base / "gatekeeper-invocations.log")
                .read_text(encoding="utf-8")
                .splitlines()
                if line.strip()
            ]
            argv = log_lines[0]["argv"]
            self.assertIn("--socket", argv)
            self.assertIn(custom_uri, argv)

    def _stop_fake_gatekeeper_from_pidfile(self, env: ScriptEnv) -> None:
        pid = _read_pidfile(env.home / ".cache" / "gatekeeper" / "gatekeeper.pid")
        self.assertIsNotNone(pid, "expected Gatekeeper pidfile to exist")
        _kill_pid(pid)

    def test_cutover_twice_does_not_back_up_managed_autostart_and_rollback_is_clean(self):
        with ScriptEnv("gk-cutover-twice-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            autostart = env.home / ".config" / "autostart"
            backup1 = env.base / "backup1"
            backup2 = env.base / "backup2"

            first = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup1),
            )
            self.assertEqual(first.returncode, 0, msg=_combined(first))
            generated = (autostart / "gatekeeper.desktop").read_text(encoding="utf-8")
            self.assertIn("X-Gatekeeper-Managed=true", generated)
            self.assertFalse((backup1 / "autostart" / "gatekeeper.desktop.pre-existing").exists())
            self._stop_fake_gatekeeper_from_pidfile(env)

            second = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup2),
            )
            self.assertEqual(second.returncode, 0, msg=_combined(second))
            self.assertFalse((backup2 / "autostart" / "gatekeeper.desktop.pre-existing").exists())
            generated2 = (autostart / "gatekeeper.desktop").read_text(encoding="utf-8")
            self.assertIn("X-Gatekeeper-Managed=true", generated2)
            self._stop_fake_gatekeeper_from_pidfile(env)

            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup2)
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertTrue((autostart / "opensnitch_ui.desktop").is_file())
            self.assertFalse((autostart / "opensnitch_ui.desktop.disabled").exists())
            self.assertFalse((autostart / "opensnitch_ui.desktop.disabled.gatekeeper-managed").exists())
            self.assertFalse((autostart / "gatekeeper.desktop").exists())
            self.assertFalse((autostart / "gatekeeper.desktop.disabled").exists())

    def test_failed_second_cutover_does_not_create_duplicate_autostart_on_rollback(self):
        with ScriptEnv("gk-cutover-fail-second-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            autostart = env.home / ".config" / "autostart"
            backup1 = env.base / "backup1"
            backup2 = env.base / "backup2"

            first = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup1),
            )
            self.assertEqual(first.returncode, 0, msg=_combined(first))
            self._stop_fake_gatekeeper_from_pidfile(env)

            second = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup2),
                extra_env={"FAKE_GATEKEEPER_MODE": "exit"},
            )
            self.assertNotEqual(second.returncode, 0)
            self.assertFalse((backup2 / "autostart" / "gatekeeper.desktop.pre-existing").exists())
            self.assertIn(
                "X-Gatekeeper-Managed=true",
                (autostart / "gatekeeper.desktop").read_text(encoding="utf-8"),
            )

            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup2)
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertTrue((autostart / "opensnitch_ui.desktop").is_file())
            self.assertFalse((autostart / "opensnitch_ui.desktop.disabled").exists())
            self.assertFalse((autostart / "gatekeeper.desktop").exists())
            self.assertFalse((autostart / "gatekeeper.desktop.disabled").exists())

    def test_foreign_gatekeeper_autostart_backup_survives_repeated_cutover(self):
        with ScriptEnv("gk-cutover-foreign-gk-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            autostart = env.home / ".config" / "autostart"
            foreign = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=My Gatekeeper Launcher\n"
                "Exec=/opt/custom/run-gatekeeper %U\n"
            )
            (autostart / "gatekeeper.desktop").write_text(foreign, encoding="utf-8")
            backup1 = env.base / "backup1"
            backup2 = env.base / "backup2"

            first = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup1),
            )
            self.assertEqual(first.returncode, 0, msg=_combined(first))
            pre1 = backup1 / "autostart" / "gatekeeper.desktop.pre-existing"
            self.assertEqual(pre1.read_text(encoding="utf-8"), foreign)
            self._stop_fake_gatekeeper_from_pidfile(env)

            second = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup2),
            )
            self.assertEqual(second.returncode, 0, msg=_combined(second))
            pre2 = backup2 / "autostart" / "gatekeeper.desktop.pre-existing"
            self.assertEqual(pre2.read_text(encoding="utf-8"), foreign)
            self.assertEqual(pre1.read_text(encoding="utf-8"), foreign)
            self._stop_fake_gatekeeper_from_pidfile(env)

            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup2)
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertEqual(
                (autostart / "gatekeeper.desktop").read_text(encoding="utf-8"), foreign
            )
            self.assertTrue((autostart / "opensnitch_ui.desktop").is_file())

    def test_cutover_recognizes_legacy_generated_autostart_without_marker(self):
        with ScriptEnv("gk-cutover-legacy-autostart-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            autostart = env.home / ".config" / "autostart"
            legacy = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=Gatekeeper\n"
                "GenericName=Application Firewall\n"
                "Comment=Consumer-friendly firewall frontend for OpenSnitch\n"
                f'Exec="{repo}/scripts/gatekeeper" --socket "{env.env["GATEKEEPER_DEFAULT_SOCKET"]}" --background\n'
                "Icon=gatekeeper\n"
                "Terminal=false\n"
                "Categories=System;Security;Monitor;\n"
                "X-GNOME-Autostart-Delay=3\n"
                "X-GNOME-Autostart-enabled=true\n"
            )
            (autostart / "gatekeeper.desktop").write_text(legacy, encoding="utf-8")
            backup = env.base / "backup"

            result = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup),
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertFalse(
                (backup / "autostart" / "gatekeeper.desktop.pre-existing").exists()
            )
            self.assertIn(
                "Gatekeeper-managed",
                result.stdout,
            )

    def test_cutover_honors_xdg_config_home_for_settings_and_autostart(self):
        with ScriptEnv("gk-cutover-xdg-config-") as env:
            config_home = env.base / "xdg-config"
            env.env["XDG_CONFIG_HOME"] = str(config_home)
            settings_dir = config_home / "opensnitch"
            autostart = config_home / "autostart"
            settings_dir.mkdir(parents=True)
            autostart.mkdir(parents=True)
            settings = settings_dir / "settings.conf"
            settings.write_text("[General]\ncustom-config-home=yes\n", encoding="utf-8")
            stock = autostart / "opensnitch_ui.desktop"
            stock.write_text(
                "[Desktop Entry]\nName=OpenSnitch\nExec=/usr/bin/opensnitch-ui\n",
                encoding="utf-8",
            )
            env.make_etc_fixture()
            repo = env.make_fake_repo()
            backup = env.base / "backup"

            result = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup),
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertEqual(
                (backup / "config" / "settings.conf").read_text(encoding="utf-8"),
                "[General]\ncustom-config-home=yes\n",
            )
            self.assertEqual(
                (backup / "autostart" / "opensnitch_ui.desktop").read_text(encoding="utf-8"),
                "[Desktop Entry]\nName=OpenSnitch\nExec=/usr/bin/opensnitch-ui\n",
            )
            manifest = _parse_manifest(backup / "SHA256SUMS")
            self.assertIn(str(settings), {path for _digest, path in manifest})
            self.assertTrue((autostart / "opensnitch_ui.desktop.disabled").is_file())
            gk_desktop = (autostart / "gatekeeper.desktop").read_text(encoding="utf-8")
            self.assertIn("X-Gatekeeper-Managed=true", gk_desktop)
            self.assertFalse((env.home / ".config" / "autostart").exists())
            self.assertFalse((env.home / ".config" / "opensnitch").exists())

            # Simulate a post-cutover settings change, then restore from backup
            # into the custom XDG_CONFIG_HOME before the stock UI starts.
            settings.write_text("[General]\nchanged-after-cutover=yes\n", encoding="utf-8")
            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh",
                "--yes",
                "--backup-dir",
                str(backup),
                "--restore-configs",
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertEqual(
                settings.read_text(encoding="utf-8"),
                "[General]\ncustom-config-home=yes\n",
            )
            snapshot = json.loads(env.stock_ui_snapshot.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["settings"], "[General]\ncustom-config-home=yes\n")
            self.assertTrue(stock.is_file())
            self.assertFalse((autostart / "opensnitch_ui.desktop.disabled").exists())
            self.assertFalse((autostart / "gatekeeper.desktop").exists())

    def test_cutover_preserves_preexisting_disabled_stock_autostart(self):
        with ScriptEnv("gk-cutover-preexisting-disabled-") as env:
            env.make_etc_fixture()
            autostart = env.home / ".config" / "autostart"
            autostart.mkdir(parents=True)
            disabled = autostart / "opensnitch_ui.desktop.disabled"
            disabled.write_text("PRE-EXISTING DISABLED STOCK\n", encoding="utf-8")
            repo = env.make_fake_repo()
            backup = env.base / "backup"

            result = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup),
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertEqual(
                (backup / "autostart" / "opensnitch_ui.desktop.disabled").read_text(
                    encoding="utf-8"
                ),
                "PRE-EXISTING DISABLED STOCK\n",
            )
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )
            self.assertFalse((autostart / "opensnitch_ui.desktop").exists())

            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup)
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertFalse((autostart / "opensnitch_ui.desktop").exists())
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )
            self.assertFalse((autostart / "gatekeeper.desktop").exists())
            self.assertIn("Preserved pre-existing disabled", rollback.stdout)

    def test_cutover_preserves_both_active_and_preexisting_disabled_stock_autostart(self):
        with ScriptEnv("gk-cutover-both-autostart-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            autostart = env.home / ".config" / "autostart"
            stock = autostart / "opensnitch_ui.desktop"
            original_stock = stock.read_text(encoding="utf-8")
            disabled = autostart / "opensnitch_ui.desktop.disabled"
            disabled.write_text("PRE-EXISTING DISABLED STOCK\n", encoding="utf-8")
            repo = env.make_fake_repo()
            backup = env.base / "backup"

            result = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup),
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertEqual(
                (backup / "autostart" / "opensnitch_ui.desktop").read_text(encoding="utf-8"),
                original_stock,
            )
            self.assertEqual(
                (backup / "autostart" / "opensnitch_ui.desktop.disabled").read_text(
                    encoding="utf-8"
                ),
                "PRE-EXISTING DISABLED STOCK\n",
            )
            self.assertFalse(stock.exists())
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )

            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup)
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertEqual(stock.read_text(encoding="utf-8"), original_stock)
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )
            self.assertFalse((autostart / "gatekeeper.desktop").exists())

    def test_repeated_cutover_carries_forward_active_stock_backup(self):
        with ScriptEnv("gk-cutover-both-twice-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            autostart = env.home / ".config" / "autostart"
            stock = autostart / "opensnitch_ui.desktop"
            original_stock = stock.read_text(encoding="utf-8")
            disabled = autostart / "opensnitch_ui.desktop.disabled"
            disabled.write_text("PRE-EXISTING DISABLED STOCK\n", encoding="utf-8")
            repo = env.make_fake_repo()
            backup1 = env.base / "backup1"
            backup2 = env.base / "backup2"

            first = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup1),
            )
            self.assertEqual(first.returncode, 0, msg=_combined(first))
            self.assertEqual(
                (backup1 / "autostart" / "opensnitch_ui.desktop").read_text(
                    encoding="utf-8"
                ),
                original_stock,
            )
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )
            self.assertFalse(stock.exists())
            self._stop_fake_gatekeeper_from_pidfile(env)

            second = env.run(
                repo / "scripts" / "backup-cutover.sh",
                "--yes",
                "--backup-dir",
                str(backup2),
            )
            self.assertEqual(second.returncode, 0, msg=_combined(second))
            self.assertEqual(
                (backup2 / "autostart" / "opensnitch_ui.desktop").read_text(
                    encoding="utf-8"
                ),
                original_stock,
            )
            self.assertEqual(
                (backup2 / "autostart" / "opensnitch_ui.desktop.disabled").read_text(
                    encoding="utf-8"
                ),
                "PRE-EXISTING DISABLED STOCK\n",
            )
            manifest = dict(
                (path, digest)
                for digest, path in _parse_manifest(backup2 / "SHA256SUMS")
            )
            self.assertEqual(
                manifest.get(str(stock)),
                hashlib.sha256(original_stock.encode("utf-8")).hexdigest(),
            )
            self._stop_fake_gatekeeper_from_pidfile(env)

            rollback = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup2)
            )
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertEqual(
                stock.read_text(encoding="utf-8"), original_stock
            )
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )
            self.assertFalse((autostart / "gatekeeper.desktop").exists())

    def test_rollback_without_backup_preserves_preexisting_disabled_stock_autostart(self):
        with ScriptEnv("gk-rollback-no-backup-disabled-") as env:
            env.make_etc_fixture()
            autostart = env.home / ".config" / "autostart"
            autostart.mkdir(parents=True)
            disabled = autostart / "opensnitch_ui.desktop.disabled"
            disabled.write_text("PRE-EXISTING DISABLED STOCK\n", encoding="utf-8")
            repo = env.make_fake_repo()

            cutover = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertEqual(cutover.returncode, 0, msg=_combined(cutover))
            self._stop_fake_gatekeeper_from_pidfile(env)
            self.assertFalse((autostart / "opensnitch_ui.desktop").exists())
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )

            rollback = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(rollback.returncode, 0, msg=_combined(rollback))
            self.assertFalse((autostart / "opensnitch_ui.desktop").exists())
            self.assertEqual(
                disabled.read_text(encoding="utf-8"), "PRE-EXISTING DISABLED STOCK\n"
            )
            self.assertFalse((autostart / "gatekeeper.desktop").exists())
            self.assertIn("Preserved pre-existing disabled", rollback.stdout)
            self.assertTrue(env.stock_ui_snapshot.is_file())

    def test_cutover_preflight_validation_failures(self):
        with ScriptEnv("gk-cutover-preflight-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            env.env["GATEKEEPER_STOCK_UI"] = str(env.base / "missing-ui")
            result = env.run(repo / "scripts" / "backup-cutover.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing or not executable", _combined(result))
            self.assertFalse((env.base / "install.log").exists())

        with ScriptEnv("gk-cutover-nonempty-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            existing = env.base / "existing-backup"
            existing.mkdir()
            (existing / "keep.txt").write_text("x", encoding="utf-8")
            result = env.run(
                repo / "scripts" / "backup-cutover.sh", "--yes", "--backup-dir", str(existing)
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("new or empty directory", _combined(result))
            self.assertEqual((existing / "keep.txt").read_text(encoding="utf-8"), "x")


class RollbackScriptTests(unittest.TestCase):
    def test_help_invalid_args_and_custom_socket_refusal(self):
        script = _ROOT / "scripts" / "rollback.sh"
        with ScriptEnv("gk-rollback-args-") as env:
            env.make_home_fixture()
            result = env.run(script, "--help")
            self.assertEqual(result.returncode, 0)
            self.assertIn("Usage:", result.stdout)
            self.assertIn("NOT restored", result.stdout)
            self.assertIn("requires the stock UI", result.stdout)

            result = env.run(script, "--bogus")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Unknown argument", result.stderr)

            result = env.run(script, "--backup-dir")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Missing value for --backup-dir", result.stderr)

            result = env.run(script, "--backup-dir=", "--yes")
            self.assertEqual(result.returncode, 2)
            self.assertIn("Missing value for --backup-dir", result.stderr)

            result = env.run(script, "--yes", "--restore-configs")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--restore-configs requires --backup-dir", _combined(result))
            self.assertFalse(env.stock_ui_snapshot.exists())
            self.assertTrue(
                (env.home / ".config" / "autostart" / "opensnitch_ui.desktop").is_file()
            )

            env.env["GATEKEEPER_SOCKET"] = f"unix://{env.base / 'custom.sock'}"
            result = env.run(script, "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires the stock UI socket", _combined(result))
            self.assertFalse(env.stock_ui_snapshot.exists())
            self.assertFalse((env.base / "custom.sock").exists())

            env.env["GATEKEEPER_SOCKET"] = "not-a-uri"
            result = env.run(script, "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Invalid GATEKEEPER_SOCKET", _combined(result))

    def test_rollback_stops_gatekeeper_cleans_socket_restores_autostart_and_starts_stock_ui(self):
        with ScriptEnv("gk-rollback-ok-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            autostart = env.home / ".config" / "autostart"
            stock = autostart / "opensnitch_ui.desktop"
            stock.rename(autostart / "opensnitch_ui.desktop.disabled")
            (autostart / "opensnitch_ui.desktop.disabled").write_text(
                "DISABLED STOCK ENTRY\n", encoding="utf-8"
            )
            (autostart / "opensnitch_ui.desktop.disabled.gatekeeper-managed").write_text(
                "managed by backup-cutover.sh\n", encoding="utf-8"
            )
            (autostart / "gatekeeper.desktop").write_text(
                "CURRENT GK ENTRY\n", encoding="utf-8"
            )
            backup = env.base / "backup"
            (backup / "autostart").mkdir(parents=True)
            (backup / "autostart" / "opensnitch_ui.desktop").write_text(
                "STOCK BACKUP ENTRY\n", encoding="utf-8"
            )
            (backup / "autostart" / "gatekeeper.desktop.pre-existing").write_text(
                "PREEXISTING GK ENTRY\n", encoding="utf-8"
            )

            proc = env.start_fake_gatekeeper(repo)
            for _ in range(100):
                if env.socket_path.exists():
                    break
                time.sleep(0.02)
            self.assertTrue(env.socket_path.exists())

            result = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup)
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertIn("Removed stale socket", result.stdout)
            self.assertIn("Restored stock autostart entry", result.stdout)
            self.assertIn("Restored pre-existing Gatekeeper autostart entry", result.stdout)
            self.assertIn("Stock UI is listening", result.stdout)

            deadline = time.time() + 2
            while proc.poll() is None and time.time() < deadline:
                time.sleep(0.02)
            self.assertIsNotNone(proc.poll(), "fake Gatekeeper was not stopped")
            self.assertEqual(stock.read_text(encoding="utf-8"), "DISABLED STOCK ENTRY\n")
            self.assertFalse((autostart / "opensnitch_ui.desktop.disabled").exists())
            self.assertFalse(
                (autostart / "opensnitch_ui.desktop.disabled.gatekeeper-managed").exists()
            )
            self.assertEqual(
                (autostart / "gatekeeper.desktop").read_text(encoding="utf-8"),
                "PREEXISTING GK ENTRY\n",
            )
            self.assertTrue(env.stock_ui_snapshot.is_file())
            self.assertTrue(env.socket_path.exists())
            self.assertTrue(env.stock_ui_pidfile.is_file())
            stock_pid = _read_pidfile(env.stock_ui_pidfile)
            self.assertIsNotNone(stock_pid)
            with contextlib.suppress(OSError):
                os.kill(stock_pid, 0)

    def test_rollback_restores_stock_autostart_from_backup_without_disabled_file(self):
        with ScriptEnv("gk-rollback-autostart-") as env:
            env.make_home_fixture()
            stock = env.home / ".config" / "autostart" / "opensnitch_ui.desktop"
            stock.unlink()
            backup = env.base / "backup"
            (backup / "autostart").mkdir(parents=True)
            (backup / "autostart" / "opensnitch_ui.desktop").write_text(
                "BACKUP STOCK ENTRY\n", encoding="utf-8"
            )
            result = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup)
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertEqual(stock.read_text(encoding="utf-8"), "BACKUP STOCK ENTRY\n")
            self.assertIn("from backup", result.stdout)

    def test_rollback_refuses_live_socket_and_foreign_file(self):
        with ScriptEnv("gk-rollback-live-") as env:
            env.make_home_fixture()
            stock = env.home / ".config" / "autostart" / "opensnitch_ui.desktop"
            original = stock.read_text(encoding="utf-8")
            listener = env.make_live_listener()
            try:
                result = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            finally:
                listener.close()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Something is still listening", _combined(result))
            self.assertEqual(stock.read_text(encoding="utf-8"), original)
            self.assertFalse(env.stock_ui_snapshot.exists())

        with ScriptEnv("gk-rollback-foreign-") as env:
            env.make_home_fixture()
            env.socket_path.parent.mkdir(parents=True, exist_ok=True)
            env.socket_path.write_text("not a socket\n", encoding="utf-8")
            result = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("socket", _combined(result).lower())
            self.assertEqual(env.socket_path.read_text(encoding="utf-8"), "not a socket\n")
            self.assertFalse(env.stock_ui_snapshot.exists())
            self.assertTrue(
                (env.home / ".config" / "autostart" / "opensnitch_ui.desktop").is_file()
            )

    def test_rollback_restore_configs_happens_before_stock_ui_starts(self):
        with ScriptEnv("gk-rollback-restore-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            settings = env.home / ".config" / "opensnitch" / "settings.conf"
            settings.write_text("CURRENT SETTINGS\n", encoding="utf-8")
            default_cfg = env.etc_dir / "default-config.json"
            system_fw = env.etc_dir / "system-fw.json"
            default_cfg.write_text("CURRENT CONFIG\n", encoding="utf-8")
            system_fw.write_text("CURRENT FW\n", encoding="utf-8")
            default_cfg.chmod(0o644)
            system_fw.chmod(0o644)
            new_rule = env.etc_dir / "rules" / "created-after-cutover.json"
            new_rule.write_text('{"name":"new"}\n', encoding="utf-8")

            backup = env.base / "backup"
            (backup / "etc").mkdir(parents=True)
            (backup / "config").mkdir(parents=True)
            (backup / "etc" / "default-config.json").write_text(
                "RESTORED CONFIG\n", encoding="utf-8"
            )
            (backup / "etc" / "system-fw.json").write_text(
                "RESTORED FW\n", encoding="utf-8"
            )
            (backup / "etc" / "METADATA").write_text(
                f"{os.getuid()}:{os.getgid()} 640 {default_cfg}\n"
                f"{os.getuid()}:{os.getgid()} 600 {system_fw}\n",
                encoding="utf-8",
            )
            (backup / "config" / "settings.conf").write_text(
                "RESTORED SETTINGS\n", encoding="utf-8"
            )

            result = env.run(
                _ROOT / "scripts" / "rollback.sh",
                "--yes",
                "--backup-dir",
                str(backup),
                "--restore-configs",
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            snapshot = json.loads(env.stock_ui_snapshot.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["settings"], "RESTORED SETTINGS\n")
            self.assertEqual(snapshot["default_config"], "RESTORED CONFIG\n")
            self.assertEqual(snapshot["system_fw"], "RESTORED FW\n")
            self.assertEqual(settings.read_text(encoding="utf-8"), "RESTORED SETTINGS\n")
            self.assertEqual(default_cfg.read_text(encoding="utf-8"), "RESTORED CONFIG\n")
            self.assertEqual(system_fw.read_text(encoding="utf-8"), "RESTORED FW\n")
            self.assertEqual(stat.S_IMODE(default_cfg.stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE(system_fw.stat().st_mode), 0o600)
            self.assertEqual(new_rule.read_text(encoding="utf-8"), '{"name":"new"}\n')
            out = result.stdout
            self.assertLess(
                out.index("Restoring OpenSnitch config/settings"),
                out.index("Starting stock OpenSnitch UI"),
            )
            self.assertIn("Existing rules were not modified.", out)

    def test_rollback_restore_failure_still_starts_stock_ui_and_reports_error(self):
        with ScriptEnv("gk-rollback-restore-fail-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            default_cfg = env.etc_dir / "default-config.json"
            default_cfg.write_text("CURRENT CONFIG\n", encoding="utf-8")
            backup = env.base / "backup"
            (backup / "etc").mkdir(parents=True)
            (backup / "config").mkdir(parents=True)
            (backup / "etc" / "default-config.json").write_text(
                "RESTORED CONFIG\n", encoding="utf-8"
            )
            (backup / "etc" / "METADATA").write_text(
                f"{os.getuid()}:{os.getgid()} 640 {default_cfg}\n",
                encoding="utf-8",
            )
            (backup / "config" / "settings.conf").write_text(
                "RESTORED SETTINGS\n", encoding="utf-8"
            )
            env.env["FAKE_SUDO_FAIL_CMD"] = "install"
            result = env.run(
                _ROOT / "scripts" / "rollback.sh",
                "--yes",
                "--backup-dir",
                str(backup),
                "--restore-configs",
            )
            self.assertNotEqual(result.returncode, 0)
            combined = _combined(result)
            self.assertIn("could not restore", combined)
            self.assertIn("some config files could not be restored", combined)
            self.assertTrue(env.stock_ui_snapshot.is_file())
            snapshot = json.loads(env.stock_ui_snapshot.read_text(encoding="utf-8"))
            self.assertEqual(snapshot["settings"], "RESTORED SETTINGS\n")
            self.assertEqual(default_cfg.read_text(encoding="utf-8"), "CURRENT CONFIG\n")

    def test_rollback_restore_preflight_failure_leaves_gatekeeper_running(self):
        with ScriptEnv("gk-rollback-preflight-") as env:
            env.make_etc_fixture()
            env.make_home_fixture()
            repo = env.make_fake_repo()
            proc = env.start_fake_gatekeeper(repo)
            for _ in range(100):
                if env.socket_path.exists():
                    break
                time.sleep(0.02)
            self.assertTrue(env.socket_path.exists())
            result = env.run(
                _ROOT / "scripts" / "rollback.sh",
                "--yes",
                "--backup-dir",
                str(env.base / "missing-backup"),
                "--restore-configs",
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not found", _combined(result))
            self.assertIsNone(proc.poll())
            self.assertTrue(env.socket_path.exists())
            self.assertFalse(env.stock_ui_snapshot.exists())

    def test_rollback_ignores_managed_entry_in_stale_pre_existing_backup(self):
        with ScriptEnv("gk-rollback-managed-preexisting-") as env:
            env.make_home_fixture()
            autostart = env.home / ".config" / "autostart"
            (autostart / "gatekeeper.desktop").write_text(
                "CURRENT MANAGED ENTRY\n", encoding="utf-8"
            )
            backup = env.base / "backup"
            (backup / "autostart").mkdir(parents=True)
            (backup / "autostart" / "gatekeeper.desktop.pre-existing").write_text(
                "[Desktop Entry]\n"
                "Type=Application\n"
                "Name=Gatekeeper\n"
                "Comment=Consumer-friendly firewall frontend for OpenSnitch\n"
                "Exec=\"/old/repo/scripts/gatekeeper\" --socket \"unix:///tmp/osui.sock\" --background\n"
                "Icon=gatekeeper\n"
                "Terminal=false\n"
                "Categories=System;Security;Monitor;\n"
                "X-GNOME-Autostart-Delay=3\n"
                "X-GNOME-Autostart-enabled=true\n"
                "X-Gatekeeper-Managed=true\n",
                encoding="utf-8",
            )

            result = env.run(
                _ROOT / "scripts" / "rollback.sh", "--yes", "--backup-dir", str(backup)
            )
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertFalse((autostart / "gatekeeper.desktop").exists())
            self.assertIn("Ignored managed Gatekeeper autostart backup", result.stdout)

    def test_rollback_legacy_cleanup_without_install_state(self):
        with ScriptEnv("gk-rollback-legacy-") as env:
            env.make_home_fixture()
            local_bin = env.home / ".local" / "bin"
            apps = env.home / ".local" / "share" / "applications"
            icon_dir = env.home / ".local" / "share" / "icons" / "hicolor" / "256x256" / "apps"
            desktop = env.home / "Desktop"
            for directory in (local_bin, apps, icon_dir, desktop):
                directory.mkdir(parents=True)
            launcher = local_bin / "gatekeeper"
            launcher.symlink_to(_ROOT / "scripts" / "gatekeeper")
            menu = apps / "gatekeeper.desktop"
            menu.write_text(
                f'[Desktop Entry]\nExec="{_ROOT}/scripts/gatekeeper"\n', encoding="utf-8"
            )
            shortcut = desktop / "Gatekeeper.desktop"
            shortcut.write_text(
                f'[Desktop Entry]\nExec="{_ROOT}/scripts/gatekeeper"\n', encoding="utf-8"
            )
            icon = icon_dir / "gatekeeper.png"
            icon.write_bytes(b"\x89PNG\r\n\x1a\nrest")

            result = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertFalse(launcher.exists())
            self.assertFalse(menu.exists())
            self.assertFalse(shortcut.exists())
            self.assertFalse(icon.exists())
            self.assertTrue(env.stock_ui_snapshot.is_file())

    def test_rollback_legacy_cleanup_preserves_package_icon_in_xdg_data_dirs(self):
        with ScriptEnv("gk-rollback-legacy-icon-") as env:
            env.make_home_fixture()
            user_icon_dir = (
                env.home / ".local" / "share" / "icons" / "hicolor" / "256x256" / "apps"
            )
            user_icon_dir.mkdir(parents=True)
            user_icon = user_icon_dir / "gatekeeper.png"
            user_icon.write_bytes(b"\x89PNG\r\n\x1a\nuser-icon")

            package_data = env.base / "package-share"
            package_icon_dir = (
                package_data / "icons" / "hicolor" / "256x256" / "apps"
            )
            package_icon_dir.mkdir(parents=True)
            package_icon = package_icon_dir / "gatekeeper.png"
            package_icon.write_bytes(b"\x89PNG\r\n\x1a\npackage-icon")
            env.env["XDG_DATA_DIRS"] = f"{package_data}:/usr/share"

            result = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertFalse(user_icon.exists())
            self.assertTrue(package_icon.is_file())
            self.assertEqual(
                package_icon.read_bytes(), b"\x89PNG\r\n\x1a\npackage-icon"
            )
            self.assertTrue(env.stock_ui_snapshot.is_file())

    def test_rollback_legacy_cleanup_preserves_desktop_in_xdg_data_dirs(self):
        with ScriptEnv("gk-rollback-legacy-desktop-") as env:
            env.make_home_fixture()
            apps = env.home / ".local" / "share" / "applications"
            desktop = env.home / "Desktop"
            for directory in (apps, desktop):
                directory.mkdir(parents=True)
            menu = apps / "gatekeeper.desktop"
            menu_text = f'[Desktop Entry]\nExec="{_ROOT}/scripts/gatekeeper"\n'
            menu.write_text(menu_text, encoding="utf-8")
            shortcut = desktop / "Gatekeeper.desktop"
            shortcut.write_text(menu_text, encoding="utf-8")

            system_data = env.base / "system-share"
            system_apps = system_data / "applications"
            system_apps.mkdir(parents=True)
            system_menu = system_apps / "gatekeeper.desktop"
            system_menu.write_text(menu_text, encoding="utf-8")
            env.env["XDG_DATA_DIRS"] = f"{system_data}:/usr/share"

            result = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertEqual(result.returncode, 0, msg=_combined(result))
            self.assertFalse(menu.exists())
            self.assertFalse(shortcut.exists())
            self.assertTrue(system_menu.is_file())
            self.assertEqual(system_menu.read_text(encoding="utf-8"), menu_text)
            self.assertTrue(env.stock_ui_snapshot.is_file())

    def test_rollback_stock_ui_start_failure_is_reported(self):
        with ScriptEnv("gk-rollback-ui-fail-") as env:
            env.make_home_fixture()
            env.env["FAKE_STOCK_UI_MODE"] = "exit"
            result = env.run(_ROOT / "scripts" / "rollback.sh", "--yes")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("did not start listening", _combined(result))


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
